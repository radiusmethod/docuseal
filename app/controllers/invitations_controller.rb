# frozen_string_literal: true

class InvitationsController < Devise::PasswordsController
  include PasswordLoginGuard

  prepend_before_action :ensure_password_login_enabled!

  def update
    super do |resource|
      resource.confirmed_at ||= Time.current if resource.errors.empty?

      PasswordsController::Current.user = resource
    end
  end
end
