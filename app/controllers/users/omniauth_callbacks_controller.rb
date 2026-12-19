# frozen_string_literal: true

module Users
  class OmniauthCallbacksController < Devise::OmniauthCallbacksController
    # The callback must run on a fresh instance too: it is how the first admin
    # is created when GOOGLE_ALLOWED_DOMAIN is set (see GoogleOauth.bootstrap_admin).
    skip_before_action :maybe_redirect_to_setup

    before_action :ensure_google_oauth_enabled!

    around_action :with_browser_locale

    def google_oauth2
      result = GoogleOauth.authenticate(request.env['omniauth.auth'], app_url: request.base_url)

      if result.user
        set_flash_message(:notice, :success, kind: 'Google') if is_navigational_format?

        sign_in_and_redirect(result.user, event: :authentication)
      else
        redirect_to after_omniauth_failure_path_for(resource_name), alert: result.error
      end
    end

    private

    # On a fresh instance the sign-in page redirects to /setup and the flash
    # would be lost on the way, so send the user straight there.
    def after_omniauth_failure_path_for(scope)
      User.exists? ? new_session_path(scope) : setup_index_path
    end

    def ensure_google_oauth_enabled!
      raise ActionController::RoutingError, 'Not Found' unless GoogleOauth.enabled?
    end
  end
end
