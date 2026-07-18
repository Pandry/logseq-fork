(ns frontend.auth.oidc
  "Generic OAuth2/OIDC login (Authorization Code + PKCE) against the
   effective provider from `frontend.handler.sync-profile/oauth-provider` --
   the built-in Logseq provider by default, a user-configured global custom
   provider (see the custom sign-in provider settings), or the current
   graph's sync-profile override. Replaces the former Cognito/Amplify
   specific login.

   Per platform:
   - Web: full-page redirect to the provider's authorize endpoint; the
     provider redirects back to the app origin with ?code=&state=, which
     `handle-web-callback!` picks up on boot (the router uses fragment
     routing, so the query string never clashes with in-app routes).
   - Desktop: delegates the HTTP-listener/browser/PKCE work to the Electron
     main process (electron.handler's :oauthLogin), which reuses
     logseq.cli.auth -- the same code path as the `logseq login` CLI command.
   - Mobile: system browser via Capacitor plus the logseq://auth-callback
     deep link (see mobile.deeplink), exchanging the code in-process since a
     Capacitor WebView can't bind a TCP socket the way Electron's main
     process can."
  (:require ["@capacitor/browser" :refer [^js Browser]]
            ["@capacitor/core" :refer [^js CapacitorHttp]]
            ["oauth4webapi" :as oauth]
            [cljs-bean.core :as bean]
            [electron.ipc :as ipc]
            [frontend.config :as config]
            [frontend.context.i18n :refer [t]]
            [frontend.handler.notification :as notification]
            [frontend.handler.sync-profile :as sync-profile]
            [frontend.handler.user :as user]
            [frontend.mobile.util :as mobile-util]
            [frontend.state :as state]
            [frontend.util :as util]
            [promesa.core :as p]))

;; Discovery
;; ---------

(defn <discover-endpoints
  "Fetch and validate `issuer`'s /.well-known/openid-configuration.
   Resolves to {:authorize-endpoint ... :token-endpoint ... :logout-endpoint ...}
   (:logout-endpoint may be nil); rejects when the document can't be fetched
   or its issuer doesn't match `issuer`."
  [issuer]
  (let [issuer-url (js/URL. issuer)]
    (p/let [resp (oauth/discoveryRequest issuer-url #js {:algorithm "oidc"})
            ^js as (oauth/processDiscoveryResponse issuer-url resp)]
      {:authorize-endpoint (.-authorization_endpoint as)
       :token-endpoint (.-token_endpoint as)
       :logout-endpoint (.-end_session_endpoint as)})))

(defn <resolve-provider-endpoints
  "Resolve the endpoints for a custom provider being saved in the settings.
   Manual endpoint overrides win; missing ones are resolved from the issuer's
   discovery document when an issuer is set. Resolves to a map of
   :authorize-endpoint/:token-endpoint/:logout-endpoint."
  [{:keys [issuer authorize-endpoint token-endpoint logout-endpoint] :as provider}]
  (cond
    (and (seq authorize-endpoint) (seq token-endpoint))
    (p/resolved (select-keys provider [:authorize-endpoint :token-endpoint :logout-endpoint]))

    (seq issuer)
    (p/let [discovered (<discover-endpoints issuer)]
      (merge discovered
             (into {}
                   (filter (comp seq val))
                   {:authorize-endpoint authorize-endpoint
                    :token-endpoint token-endpoint
                    :logout-endpoint logout-endpoint})))

    :else
    (p/rejected (ex-info "an issuer URL or explicit authorize + token endpoints are required"
                         {:code :missing-oauth-endpoints}))))

;; Shared PKCE flow pieces
;; -----------------------

(defn- <new-login-attempt
  "Generate the state + PKCE pair for one login attempt."
  []
  (let [code-verifier (oauth/generateRandomCodeVerifier)
        state (oauth/generateRandomState)]
    (p/let [code-challenge (oauth/calculatePKCECodeChallenge code-verifier)]
      {:state state
       :code-verifier code-verifier
       :code-challenge code-challenge})))

(defn- authorize-url
  [{:keys [client-id scope authorize-endpoint]} {:keys [redirect-uri state code-challenge]}]
  (let [params (doto (js/URLSearchParams.)
                 (.set "response_type" "code")
                 (.set "client_id" client-id)
                 (.set "scope" (or scope config/default-custom-oauth-scope))
                 (.set "redirect_uri" redirect-uri)
                 (.set "state" state)
                 (.set "code_challenge" code-challenge)
                 (.set "code_challenge_method" "S256"))]
    (str authorize-endpoint "?" (.toString params))))

(defn- <post-form
  "POST a form-encoded body, resolving to {:ok? ... :body ...}. Uses
   CapacitorHttp on native mobile (the WebView's fetch is subject to CORS),
   plain fetch elsewhere."
  [url form-str]
  (if (mobile-util/native-platform?)
    (p/let [^js resp (.post CapacitorHttp
                            (bean/->js {:url url
                                        :headers {"Content-Type" "application/x-www-form-urlencoded"}
                                        :data form-str}))]
      ;; CapacitorHttp may hand back an already-parsed JS object or a raw
      ;; JSON string depending on the response's Content-Type -- handle both.
      (let [raw (.-data resp)
            body (if (string? raw)
                   (js->clj (js/JSON.parse raw) :keywordize-keys true)
                   (js->clj raw :keywordize-keys true))]
        {:ok? (<= 200 (.-status resp) 299)
         :body body}))
    (p/let [resp (js/fetch url #js {:method "POST"
                                    :headers #js {"content-type" "application/x-www-form-urlencoded"}
                                    :body form-str})
            text (.text resp)]
      {:ok? (.-ok resp)
       :body (when (seq text)
               (try
                 (js->clj (js/JSON.parse text) :keywordize-keys true)
                 (catch :default _ nil)))})))

(defn- <exchange-code!
  "Exchange an authorization code for tokens at the provider's token
   endpoint. Resolves to the token response body map ({:id_token ...})."
  [{:keys [client-id token-endpoint]} {:keys [code redirect-uri code-verifier]}]
  (let [form (doto (js/URLSearchParams.)
               (.set "grant_type" "authorization_code")
               (.set "client_id" client-id)
               (.set "code" code)
               (.set "redirect_uri" redirect-uri)
               (.set "code_verifier" code-verifier))]
    (p/let [{:keys [ok? body]} (<post-form token-endpoint (.toString form))]
      (if (and ok? (:id_token body))
        body
        (throw (ex-info (or (:error_description body) (:error body) "token exchange failed")
                        {:code :oauth-token-exchange-failed
                         :body body}))))))

(defn- finish-login!
  "Record which provider these tokens belong to (so `user/set-tokens!`
   write-through caches them under the right session key), then store them."
  [provider {:keys [id_token access_token refresh_token]}]
  (sync-profile/set-active-session-key! (sync-profile/session-key provider))
  (user/set-tokens! id_token access_token refresh_token)
  (state/pub-event! [:user/fetch-info-and-graphs])
  (notification/show! (t :account/sign-in-success) :success))

(defn- show-login-error!
  [error]
  (notification/show!
   (t :account/sign-in-error (or (ex-message error) (str error)))
   :error))

;; Web
;; ---

(def ^:private web-pending-key "oauth-login-pending")

(defn- set-web-pending!
  [m]
  (.setItem js/sessionStorage web-pending-key (js/JSON.stringify (clj->js m))))

(defn- pop-web-pending!
  []
  (when-let [raw (.getItem js/sessionStorage web-pending-key)]
    (.removeItem js/sessionStorage web-pending-key)
    (try
      (js->clj (js/JSON.parse raw) :keywordize-keys true)
      (catch :default _ nil))))

(defn- web-redirect-uri
  []
  (str js/location.origin js/location.pathname))

(defn- login-web!
  "Start a web login: persist the attempt in sessionStorage (it has to
   survive the full-page redirect) and navigate to the authorize endpoint."
  []
  (let [provider (sync-profile/oauth-provider)]
    (-> (p/let [{:keys [state code-verifier code-challenge]} (<new-login-attempt)]
          ;; Stash the resolved provider too: the current graph's sync profile
          ;; decides the provider, and the exchange after the full-page
          ;; redirect must use the same one.
          (set-web-pending! {:state state
                             :code-verifier code-verifier
                             :redirect-uri (web-redirect-uri)
                             :provider provider})
          (set! js/location.href
                (authorize-url provider {:redirect-uri (web-redirect-uri)
                                         :state state
                                         :code-challenge code-challenge})))
        (p/catch show-login-error!))))

(defn- clean-callback-query!
  []
  (.replaceState js/history nil "" (str js/location.pathname js/location.hash)))

(defn handle-web-callback!
  "Called once on app boot (web only): when the current URL carries an OAuth
   authorization response (?code=&state= or ?error=) matching a pending login
   attempt, exchange the code for tokens and strip the query from the URL."
  []
  (when-not (or (util/electron?) (mobile-util/native-platform?))
    (let [params (js/URLSearchParams. js/location.search)
          code (.get params "code")
          state-param (.get params "state")
          error (.get params "error")
          error-description (.get params "error_description")]
      (when (or (and code state-param) error)
        (when-let [pending (pop-web-pending!)]
          (clean-callback-query!)
          (cond
            error
            (show-login-error! (ex-info (or error-description error) {:code :oauth-authorize-failed}))

            (not= state-param (:state pending))
            (notification/show! (t :account/sign-in-session-error) :error)

            :else
            (let [provider (or (:provider pending) (sync-profile/oauth-provider))]
              (-> (p/let [body (<exchange-code! provider
                                                {:code code
                                                 :redirect-uri (:redirect-uri pending)
                                                 :code-verifier (:code-verifier pending)})]
                    (finish-login! provider body))
                  (p/catch show-login-error!)))))))))

;; Desktop
;; -------

(defn- login-desktop!
  "Delegate to the Electron main process, which runs the loopback-server
   browser flow shared with the CLI."
  []
  (let [{:keys [client-id authorize-endpoint token-endpoint scope] :as provider} (sync-profile/oauth-provider)]
    (-> (ipc/ipc "oauthLogin" {:client-id client-id
                               :authorize-endpoint authorize-endpoint
                               :token-endpoint token-endpoint
                               :scope scope})
        (p/then (fn [{:keys [id-token access-token refresh-token]}]
                  (finish-login! provider {:id_token id-token
                                           :access_token access-token
                                           :refresh_token refresh-token})))
        (p/catch show-login-error!))))

;; Mobile
;; ------

(def ^:private mobile-redirect-uri "logseq://auth-callback")

;; Holds the state + PKCE verifier for the in-flight login attempt. Not
;; persisted across an app restart -- if the OS kills the app while the
;; system browser is open (rare, but possible under memory pressure), the
;; user just retries.
(defonce ^:private *pending (atom nil))

(defn- login-mobile!
  []
  (let [provider (sync-profile/oauth-provider)]
    (-> (p/let [{:keys [state code-verifier code-challenge]} (<new-login-attempt)]
          (reset! *pending {:state state :code-verifier code-verifier :provider provider})
          (.open Browser #js {:url (authorize-url provider {:redirect-uri mobile-redirect-uri
                                                            :state state
                                                            :code-challenge code-challenge})}))
        (p/catch (fn [error]
                   (reset! *pending nil)
                   (show-login-error! error))))))

(defn handle-mobile-callback!
  "Called from mobile.deeplink when a logseq://auth-callback URL comes in."
  [code state]
  (let [pending @*pending]
    (reset! *pending nil)
    (if-not (and code state pending (= state (:state pending)))
      (notification/show! (t :account/sign-in-session-error) :error)
      (let [provider (or (:provider pending) (sync-profile/oauth-provider))]
        (-> (p/let [body (<exchange-code! provider
                                          {:code code
                                           :redirect-uri mobile-redirect-uri
                                           :code-verifier (:code-verifier pending)})]
              (finish-login! provider body))
            (p/catch show-login-error!))))))

;; Entry point
;; -----------

(defn login!
  "Start the sign-in flow for the effective provider on the current platform."
  []
  (cond
    (util/electron?) (login-desktop!)
    (mobile-util/native-platform?) (login-mobile!)
    :else (login-web!)))
