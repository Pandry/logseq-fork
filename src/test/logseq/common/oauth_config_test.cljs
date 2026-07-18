(ns logseq.common.oauth-config-test
  (:require [cljs.test :refer [deftest is]]
            [frontend.config :as config]
            [logseq.common.oauth-config :as oauth-config]))

(deftest test-shared-oauth-config-matches-frontend-config
  (is (= config/OAUTH-CLIENT-ID oauth-config/CLIENT-ID))
  (is (= config/OAUTH-DOMAIN oauth-config/OAUTH-DOMAIN)))

(deftest test-default-provider-endpoints-derive-from-oauth-domain
  (is (= (str "https://" oauth-config/OAUTH-DOMAIN "/oauth2/authorize")
         (:authorize-endpoint oauth-config/default-provider)))
  (is (= (str "https://" oauth-config/OAUTH-DOMAIN "/oauth2/token")
         (:token-endpoint oauth-config/default-provider)))
  (is (= (str "https://" oauth-config/OAUTH-DOMAIN "/logout")
         (:logout-endpoint oauth-config/default-provider)))
  (is (= oauth-config/CLIENT-ID (:client-id oauth-config/default-provider))))

(deftest test-default-provider-is-effective-without-custom-settings
  ;; node tests have no localStorage, so no custom provider can be configured
  (is (false? (config/custom-oauth-provider-configured?)))
  (is (= oauth-config/default-provider (config/oauth-provider))))
