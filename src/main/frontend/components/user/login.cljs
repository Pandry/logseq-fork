(ns frontend.components.user.login
  "Sign-in entry points. The actual OAuth2/OIDC flow lives in
   frontend.auth.oidc; this ns only renders the buttons that start it."
  (:require [frontend.auth.oidc :as oidc]
            [frontend.context.i18n :refer [t]]
            [io.factorhouse.hsx.core :as hsx]
            [logseq.shui.ui :as shui]))

(hsx/defc page-impl
  []
  [:div.cp__user-login.flex.flex-col.items-center.gap-4.py-10
   [:h1.text-2xl.font-semibold (t :ui/login)]
   (shui/button
    {:class "w-48"
     :on-click (fn [] (oidc/login!))}
    (t :ui/login))])

(hsx/defc page
  []
  [:div.pt-10 (page-impl)])
