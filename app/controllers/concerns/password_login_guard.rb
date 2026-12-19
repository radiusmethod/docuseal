# frozen_string_literal: true

# Closes every password entry point (sign-in, reset, invitation) when
# DISABLE_PASSWORD_LOGIN is on and Google sign-in is configured. Password
# reset and invitation links sign the user in after setting a password, so
# leaving them open would bypass the setting.
module PasswordLoginGuard
  extend ActiveSupport::Concern

  private

  def ensure_password_login_enabled!
    return unless GoogleOauth.password_login_disabled?

    message = I18n.t('password_sign_in_is_disabled_sign_in_with_google')

    respond_to do |format|
      format.html { redirect_to new_user_session_path, alert: message }
      format.json { render json: { error: message }, status: :unprocessable_content }
      format.any { head :forbidden }
    end
  end
end
