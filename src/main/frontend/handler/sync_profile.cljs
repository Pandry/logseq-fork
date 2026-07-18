(ns frontend.handler.sync-profile
  "Per-graph sync profiles: each graph may override the sync server URL and/or
   the OAuth provider used to authenticate against it. A nil/absent field falls
   back to the global settings (custom localStorage config or built-in
   defaults), so graphs without a profile behave exactly as before.

   Profile shape (stored per repo URL):
     {:sync-url \"https://sync.example.com\"
      :oauth {:issuer :client-id :scope
              :authorize-endpoint :token-endpoint :logout-endpoint}}

   OAuth endpoints are stored already resolved (discovery runs when the
   profile is saved, mirroring the global provider settings).

   Sessions are cached per provider identity (token endpoint + client id), so
   graphs sharing a provider share one login and switching between graphs on
   different providers swaps sessions without a forced re-login."
  (:require [clojure.string :as string]
            [frontend.config :as config]
            [frontend.state :as state]
            [frontend.storage :as storage]))

;; Profiles
;; ========

(def ^:private profiles-storage-key :graph-sync-profiles)

(defn get-profiles
  "All per-graph profiles as a map of repo url -> profile."
  []
  (or (storage/get profiles-storage-key) {}))

(defn get-profile
  [repo]
  (when repo
    (get (get-profiles) repo)))

(defn- prune-profile
  "Drop blank strings and empty submaps so absent fields fall back to globals."
  [profile]
  (let [prune-map (fn [m]
                    (into {}
                          (remove (fn [[_ v]]
                                    (or (nil? v)
                                        (and (string? v) (string/blank? v)))))
                          m))
        oauth (some-> (:oauth profile) prune-map not-empty)
        m (cond-> (prune-map (dissoc profile :oauth))
            oauth (assoc :oauth oauth))]
    (not-empty m)))

(defn set-profile!
  "Persist `profile` for `repo`. A pruned-empty profile removes the entry."
  [repo profile]
  (when repo
    (let [profile' (prune-profile profile)
          profiles (get-profiles)
          profiles' (if profile'
                      (assoc profiles repo profile')
                      (dissoc profiles repo))]
      (if (seq profiles')
        (storage/set profiles-storage-key profiles')
        (storage/remove profiles-storage-key)))))

(defn remove-profile!
  [repo]
  (set-profile! repo nil))

;; Resolution (pure helpers + graph-aware getters)
;; ===============================================

(defn profile-oauth-configured?
  "True when a profile's :oauth override is usable on its own: a client id
   plus resolved authorize and token endpoints. Pure function."
  [oauth]
  (boolean (and (seq (:client-id oauth))
                (seq (:authorize-endpoint oauth))
                (seq (:token-endpoint oauth)))))

(defn effective-oauth-provider
  "Merge a profile's :oauth override over the global provider. The override
   only takes effect when fully configured (same rule as the global custom
   provider); otherwise the global provider is returned unchanged. Pure
   function."
  [oauth global-provider]
  (if (profile-oauth-configured? oauth)
    {:custom? true
     :issuer (:issuer oauth)
     :client-id (:client-id oauth)
     :scope (or (:scope oauth) config/default-custom-oauth-scope)
     :authorize-endpoint (:authorize-endpoint oauth)
     :token-endpoint (:token-endpoint oauth)
     :logout-endpoint (:logout-endpoint oauth)}
    global-provider))

(defn session-key
  "Identity of an auth session: provider token endpoint + client id. Graphs
   whose effective providers share this key share one login session. Pure
   function."
  [provider]
  (str (:token-endpoint provider) "|" (:client-id provider)))

(defn resolve-profile
  "Resolve the effective sync configuration for `repo`:
   {:sync-url :ws-url :http-base :oauth-provider :session-key :custom?}.
   Fields not overridden by the graph's profile fall back to the global
   settings."
  [repo]
  (let [profile (get-profile repo)
        sync-url (or (:sync-url profile)
                     (config/get-custom-sync-server-url))
        provider (effective-oauth-provider (:oauth profile) (config/oauth-provider))]
    {:sync-url sync-url
     :ws-url (if sync-url
               (config/custom-url->ws-url sync-url)
               config/default-db-sync-ws-url)
     :http-base (if sync-url
                  (config/custom-url->http-base sync-url)
                  config/default-db-sync-http-base)
     :oauth-provider provider
     :session-key (session-key provider)
     :custom? (boolean (or (:sync-url profile) (:oauth profile)))}))

(defn oauth-provider
  "Effective OAuth provider for `repo` (defaults to the current repo)."
  ([] (oauth-provider (state/get-current-repo)))
  ([repo] (:oauth-provider (resolve-profile repo))))

(defn db-sync-ws-url
  ([] (db-sync-ws-url (state/get-current-repo)))
  ([repo] (:ws-url (resolve-profile repo))))

(defn db-sync-http-base
  ([] (db-sync-http-base (state/get-current-repo)))
  ([repo] (:http-base (resolve-profile repo))))

(defn db-sync-config
  "Worker db-sync config ({:enabled? :ws-url :http-base}) for `repo`."
  ([] (db-sync-config (state/get-current-repo)))
  ([repo]
   (let [{:keys [ws-url http-base]} (resolve-profile repo)]
     {:enabled? true
      :ws-url ws-url
      :http-base http-base})))

(defn worker-app-state-payload
  "Payload for :thread-api/sync-app-state, with the oauth token endpoint and
   client id resolved from the current repo's effective provider so the worker
   refreshes tokens against the right server."
  [app-state]
  (let [{:keys [token-endpoint client-id]} (oauth-provider (:git/current-repo app-state))]
    (cond-> (select-keys app-state [:git/current-repo :config
                                    :auth/id-token :auth/access-token :auth/refresh-token
                                    :auth/oauth-token-url :auth/oauth-domain :auth/oauth-client-id
                                    :user/info])
      (seq token-endpoint)
      (assoc :auth/oauth-token-url token-endpoint)

      (seq client-id)
      (assoc :auth/oauth-client-id client-id))))

(defn push-db-sync-config-to-worker!
  "Push `repo`'s effective sync config to the db worker so it takes effect
   without restarting the app."
  ([] (push-db-sync-config-to-worker! (state/get-current-repo)))
  ([repo]
   (state/<invoke-db-worker :thread-api/set-db-sync-config (db-sync-config repo))))

;; Per-provider session (token) cache
;; ==================================

(def ^:private tokens-storage-key :sync-profile-tokens)
(def ^:private active-session-storage-key :active-session-key)

(defn get-cached-tokens
  "Cached tokens ({:id-token :access-token :refresh-token :updated-at}) for a
   provider session key, or nil."
  [session-key']
  (when (seq session-key')
    (get (storage/get tokens-storage-key) session-key')))

(defn cache-tokens!
  [session-key' {:keys [refresh-token] :as tokens}]
  (when (and (seq session-key')
             (seq refresh-token))
    (storage/set tokens-storage-key
                 (assoc (or (storage/get tokens-storage-key) {})
                        session-key'
                        (assoc tokens :updated-at (js/Date.now))))))

(defn clear-cached-tokens!
  [session-key']
  (when (seq session-key')
    (let [cache (dissoc (or (storage/get tokens-storage-key) {}) session-key')]
      (if (seq cache)
        (storage/set tokens-storage-key cache)
        (storage/remove tokens-storage-key)))))

(defn get-active-session-key
  "The session key the currently active tokens belong to. Defaults to the
   global provider's key when unset (pre-feature sessions)."
  []
  (or (storage/get active-session-storage-key)
      (session-key (config/oauth-provider))))

(defn set-active-session-key!
  [session-key']
  (if (seq session-key')
    (storage/set active-session-storage-key session-key')
    (storage/remove active-session-storage-key)))

(defn session-key-in-use?
  "True when any other profile (or the global provider) resolves to
   `session-key'`, excluding `excluded-repo`."
  [session-key' excluded-repo]
  (boolean
   (or (= session-key' (session-key (config/oauth-provider)))
       (some (fn [[repo _]]
               (and (not= repo excluded-repo)
                    (= session-key' (:session-key (resolve-profile repo)))))
             (get-profiles)))))
