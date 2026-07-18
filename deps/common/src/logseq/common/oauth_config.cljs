(ns logseq.common.oauth-config
  "Default OAuth2/OIDC provider configuration shared by the frontend, Electron
   and the CLI. The stock provider is Logseq's Cognito instance, but every
   value here is standard OAuth2/OIDC, so any compliant provider can be
   substituted (see the custom provider settings in frontend.config).")

(def CLIENT-ID "69cs1lgme7p8kbgld8n5kseii6")

(def CLI-CLIENT-ID "69cs1lgme7p8kbgld8n5kseii6")

(def OAUTH-DOMAIN "logseq-prod.auth.us-east-1.amazoncognito.com")

(def OAUTH-SCOPE "email openid phone")

(def ISSUER "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_dtagLnju8")

(def default-provider
  "The built-in OAuth provider. Endpoints are explicit (rather than resolved
   from the issuer's /.well-known/openid-configuration) so the stock login
   flow never depends on a discovery request."
  {:issuer ISSUER
   :client-id CLIENT-ID
   :scope OAUTH-SCOPE
   :authorize-endpoint (str "https://" OAUTH-DOMAIN "/oauth2/authorize")
   :token-endpoint (str "https://" OAUTH-DOMAIN "/oauth2/token")
   :logout-endpoint (str "https://" OAUTH-DOMAIN "/logout")})
