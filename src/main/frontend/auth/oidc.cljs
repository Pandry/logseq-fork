(ns frontend.auth.oidc
  "Self-hosted OIDC login (OAuth2 Authorization Code + PKCE), as an
   additional, opt-in alternative to the built-in Cognito login -- hidden
   entirely unless configured in Settings > Advanced.

   Desktop delegates the actual HTTP-listener/browser/PKCE work to the
   Electron main process (see electron.handler's :oidcLogin), which reuses
   logseq.cli.auth verbatim -- the exact same code path the `logseq login`
   CLI command already uses.

   Mobile does the equivalent in-process, since a Capacitor WebView can't
   bind a TCP socket the way the CLI/Electron main process can. It reuses
   the logseq:// deep link this app already registers natively on iOS and
   Android and already listens for (see mobile.init/mobile.deeplink) --
   originally wired up for the legacy file-sync product's hosted-UI login."
  (:require ["@capacitor/browser" :refer [^js Browser]]
            ["@capacitor/core" :refer [^js CapacitorHttp]]
            [cljs-bean.core :as bean]
            [clojure.string :as string]
            [electron.ipc :as ipc]
            [frontend.config :as config]
            [frontend.handler.notification :as notification]
            [frontend.handler.user :as user]
            [frontend.state :as state]
            [frontend.util :as util]
            [promesa.core :as p]))

(defn configured?
  []
  (config/self-hosted-oidc-login-configured?))

(defn- current-config []
  {:client-id (config/get-custom-oidc-client-id)
   :authorize-endpoint (config/get-custom-oidc-authorize-endpoint)
   :token-endpoint (config/get-custom-oidc-token-endpoint)
   :scope (config/get-custom-oidc-scope)})

;; --- Desktop --------------------------------------------------------------

(defn login-desktop!
  []
  (-> (ipc/ipc "oidcLogin" (current-config))
      (p/then (fn [{:keys [id-token access-token refresh-token]}]
                (user/set-tokens! id-token access-token refresh-token)
                (state/pub-event! [:user/fetch-info-and-graphs])
                {:ok true}))
      (p/catch (fn [error]
                 (notification/show!
                  (str "Sign-in failed: " (or (ex-message error) (str error)))
                  :error)
                 {:ok false :error error}))))

;; --- Mobile -----------------------------------------------------------

(def ^:private mobile-redirect-uri "logseq://auth-callback")
(def ^:private default-mobile-scope "openid email profile offline_access")

;; Holds the PKCE verifier + state for the in-flight login attempt. Not
;; persisted across an app restart -- if the OS kills the app while the
;; system browser is open (rare, but possible under memory pressure), the
;; user just retries. Deliberately kept simple for a first version.
(defonce *pending (atom nil))

(defn- bytes->base64url [^js u8arr]
  (-> (js/window.btoa (.apply js/String.fromCharCode nil u8arr))
      (string/replace "+" "-")
      (string/replace "/" "_")
      (string/replace "=" "")))

(defn- random-base64url [n]
  (let [arr (js/Uint8Array. n)]
    (js/crypto.getRandomValues arr)
    (bytes->base64url arr)))

(defn- sha256-base64url [s]
  (p/let [data (.encode (js/TextEncoder.) s)
          digest (js/crypto.subtle.digest "SHA-256" data)]
    (bytes->base64url (js/Uint8Array. digest))))

(defn login-mobile!
  []
  (js/console.log "[oidc] login-mobile! called")
  (try
    (-> (p/let [state (random-base64url 24)
                code-verifier (random-base64url 48)
                code-challenge (sha256-base64url code-verifier)]
          (js/console.log "[oidc] PKCE generated, state=" state)
          (reset! *pending {:state state :code-verifier code-verifier})
          (let [{:keys [client-id authorize-endpoint scope]} (current-config)
                params (doto (js/URLSearchParams.)
                         (.set "response_type" "code")
                         (.set "client_id" client-id)
                         (.set "scope" (or scope default-mobile-scope))
                         (.set "redirect_uri" mobile-redirect-uri)
                         (.set "state" state)
                         (.set "code_challenge" code-challenge)
                         (.set "code_challenge_method" "S256"))
                authorize-url (str authorize-endpoint "?" (.toString params))]
            (js/console.log "[oidc] opening browser at" authorize-url)
            (.open Browser #js {:url authorize-url})))
        (p/catch (fn [error]
                   (js/console.error "[oidc] login-mobile! async error:" error)
                   (reset! *pending nil)
                   (notification/show!
                    (str "Could not open sign-in page: " (or (ex-message error) (str error)))
                    :error))))
    (catch :default error
      (js/console.error "[oidc] login-mobile! sync error:" error)
      (reset! *pending nil)
      (notification/show!
       (str "Sign-in failed to start: " (or (ex-message error) (str error)))
       :error))))

(defn handle-callback!
  "Called from mobile.deeplink when a logseq://auth-callback URL comes in."
  [code state]
  (js/console.log "[oidc] handle-callback! called with code?" (boolean code) "state=" state "pending=" (clj->js @*pending))
  (notification/show! (str "[oidc] handle-callback! code?" (boolean code) " pending?" (boolean @*pending)) :info false)
  (let [pending @*pending]
    (reset! *pending nil)
    (cond
      (not (and code state pending (= state (:state pending))))
      (notification/show! "Sign-in failed: invalid or expired sign-in session. Please try again." :error)

      :else
      (let [{:keys [client-id token-endpoint]} (current-config)
            form (doto (js/URLSearchParams.)
                   (.set "grant_type" "authorization_code")
                   (.set "client_id" client-id)
                   (.set "code" code)
                   (.set "redirect_uri" mobile-redirect-uri)
                   (.set "code_verifier" (:code-verifier pending)))]
        (js/console.log "[oidc] exchanging code via CapacitorHttp at" token-endpoint)
        (-> (.post CapacitorHttp
                  (bean/->js {:url token-endpoint
                              :headers {"Content-Type" "application/x-www-form-urlencoded"}
                              :data (.toString form)}))
            (p/then (fn [^js resp]
                      (let [status (.-status resp)
                            raw (.-data resp)
                            ;; CapacitorHttp may hand back an already-parsed
                            ;; JS object or a raw JSON string depending on
                            ;; the response's Content-Type -- handle both.
                            body (if (string? raw)
                                   (js->clj (js/JSON.parse raw) :keywordize-keys true)
                                   (js->clj raw :keywordize-keys true))]
                        [(<= 200 status 299) body])))
            (p/then (fn [[ok? body]]
                      (if ok?
                        (do
                          (user/set-tokens! (:id_token body) (:access_token body) (:refresh_token body))
                          (state/pub-event! [:user/fetch-info-and-graphs])
                          (notification/show! "Signed in." :success))
                        (do
                          (js/console.error "[oidc] token exchange rejected:" (clj->js body))
                          (notification/show!
                           (str "Sign-in failed: " (or (:error_description body) (:error body) "unknown error"))
                           :error)))))
            (p/catch (fn [error]
                       (js/console.error "[oidc] token exchange threw:" error)
                       (notification/show!
                        (str "Sign-in failed: " (or (ex-message error) (str error)))
                        :error))))))))

(defn login!
  []
  (js/console.log "[oidc] login! called, electron?=" (util/electron?))
  (if (util/electron?)
    (login-desktop!)
    (login-mobile!)))
