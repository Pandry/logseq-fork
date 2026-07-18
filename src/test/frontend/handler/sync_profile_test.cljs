(ns frontend.handler.sync-profile-test
  (:require [cljs.test :refer [deftest is testing]]
            [frontend.config :as config]
            [frontend.handler.sync-profile :as sync-profile]
            [logseq.common.oauth-config :as oauth-config]))

(def ^:private custom-oauth
  {:issuer "https://auth.example.com"
   :client-id "my-client"
   :authorize-endpoint "https://auth.example.com/authorize"
   :token-endpoint "https://auth.example.com/token"
   :logout-endpoint "https://auth.example.com/logout"})

(deftest test-profile-oauth-configured?
  (is (true? (sync-profile/profile-oauth-configured? custom-oauth)))
  (is (false? (sync-profile/profile-oauth-configured? nil)))
  (is (false? (sync-profile/profile-oauth-configured? (dissoc custom-oauth :client-id))))
  (is (false? (sync-profile/profile-oauth-configured? (dissoc custom-oauth :token-endpoint))))
  (is (false? (sync-profile/profile-oauth-configured? (dissoc custom-oauth :authorize-endpoint)))))

(deftest test-effective-oauth-provider-override
  (testing "a fully configured override wins over the global provider"
    (let [provider (sync-profile/effective-oauth-provider custom-oauth oauth-config/default-provider)]
      (is (true? (:custom? provider)))
      (is (= "my-client" (:client-id provider)))
      (is (= "https://auth.example.com/token" (:token-endpoint provider)))
      (is (= config/default-custom-oauth-scope (:scope provider)))))
  (testing "explicit scope is preserved"
    (is (= "openid custom"
           (:scope (sync-profile/effective-oauth-provider
                    (assoc custom-oauth :scope "openid custom")
                    oauth-config/default-provider)))))
  (testing "partial or missing overrides fall back to the global provider"
    (is (= oauth-config/default-provider
           (sync-profile/effective-oauth-provider nil oauth-config/default-provider)))
    (is (= oauth-config/default-provider
           (sync-profile/effective-oauth-provider
            (dissoc custom-oauth :client-id)
            oauth-config/default-provider)))))

(deftest test-session-key
  (testing "session key is provider identity: token endpoint + client id"
    (is (= "https://auth.example.com/token|my-client"
           (sync-profile/session-key custom-oauth)))
    (is (= (sync-profile/session-key custom-oauth)
           (sync-profile/session-key (assoc custom-oauth :scope "other scope")))))
  (testing "different providers yield different keys"
    (is (not= (sync-profile/session-key custom-oauth)
              (sync-profile/session-key oauth-config/default-provider)))))

(deftest test-resolve-profile-defaults
  ;; node tests have no localStorage, so no profile or global custom settings exist
  (let [resolved (sync-profile/resolve-profile "logseq_db_test")]
    (is (= config/default-db-sync-ws-url (:ws-url resolved)))
    (is (= config/default-db-sync-http-base (:http-base resolved)))
    (is (nil? (:sync-url resolved)))
    (is (= oauth-config/default-provider (:oauth-provider resolved)))
    (is (= (sync-profile/session-key oauth-config/default-provider)
           (:session-key resolved)))
    (is (false? (:custom? resolved)))))

(deftest test-db-sync-config-defaults
  (is (= {:enabled? true
          :ws-url config/default-db-sync-ws-url
          :http-base config/default-db-sync-http-base}
         (sync-profile/db-sync-config "logseq_db_test"))))
