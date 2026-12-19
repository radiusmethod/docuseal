# frozen_string_literal: true

# Google Workspace OAuth single sign-on (Radius Method fork).
#
# Everything here is driven by environment variables and stays off unless both
# GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are set, so the app behaves exactly
# like upstream DocuSeal when they are absent.
#
# This file is required from config/application.rb (like the middleware files
# in lib/) because config/initializers/devise.rb and the User model need it at
# boot, before reloadable constants can be autoloaded.
module GoogleOauth
  PROVIDER = :google_oauth2

  # Role given to users created by GOOGLE_AUTO_PROVISION: the least-privileged
  # named role rather than admin.
  PROVISIONED_USER_ROLE = 'viewer'

  BOOTSTRAP_LOCK_KEY = 4_206_942_001

  Result = Struct.new(:user, :error, keyword_init: true)

  module_function

  def enabled?
    ENV['GOOGLE_CLIENT_ID'].present? && ENV['GOOGLE_CLIENT_SECRET'].present? && ENV['MULTITENANT'] != 'true'
  end

  def allowed_domain
    ENV['GOOGLE_ALLOWED_DOMAIN'].to_s.strip.downcase.delete_prefix('@').presence
  end

  def auto_provision?
    enabled? && allowed_domain.present? && ENV['GOOGLE_AUTO_PROVISION'] == 'true'
  end

  # The first admin can be created through Google only when sign-in is limited
  # to one Workspace domain; otherwise any Google account could claim the
  # instance. While this is on, the public password /setup form is closed.
  def bootstrap_enabled?
    enabled? && allowed_domain.present?
  end

  # DISABLE_PASSWORD_LOGIN is ignored unless Google sign-in is configured, so a
  # stray flag can't lock everyone out.
  def password_login_disabled?
    enabled? && ENV['DISABLE_PASSWORD_LOGIN'] == 'true'
  end

  def provider_options
    options = {
      scope: 'email,profile',
      prompt: 'select_account',
      name: PROVIDER.to_s
    }

    options[:hd] = allowed_domain if allowed_domain

    options
  end

  # Returns a Result with either the user to sign in or an error message.
  def authenticate(auth, app_url: nil)
    email = verified_email(auth)

    return Result.new(error: I18n.t('google_sign_in_email_not_verified')) unless email
    return Result.new(error: I18n.t('google_sign_in_domain_not_allowed')) unless allowed_email?(email, auth)

    user = User.find_by(email:)

    # API integration users never sign in interactively.
    return Result.new(error: I18n.t('google_sign_in_user_not_found')) if user&.role == 'integration'
    return sign_in_result(user) if user

    unless User.exists?
      return Result.new(error: I18n.t('google_sign_in_setup_required')) unless bootstrap_enabled?

      user = bootstrap_admin(auth, email, app_url:)

      return sign_in_result(user || User.find_by(email:))
    end

    if auto_provision?
      user = provision_user(auth, email)

      return sign_in_result(user) if user
    end

    Result.new(error: I18n.t('google_sign_in_user_not_found'))
  end

  def verified_email(auth)
    email = auth&.info&.email.to_s.strip.downcase

    return if email.blank?
    return unless email.match?(User::VALIDATE_EMAIL_REGEXP)
    return unless [true, 'true'].include?(raw_info(auth)['email_verified'])

    email
  end

  def allowed_email?(email, auth)
    return true unless allowed_domain

    return false unless email.split('@', 2).last == allowed_domain

    # Google sets `hd` only for Google Workspace accounts. Requiring it keeps
    # out consumer Google accounts registered with a company email address.
    raw_info(auth)['hd'].to_s.downcase == allowed_domain
  end

  def raw_info(auth)
    auth&.extra&.raw_info.to_h.stringify_keys
  end

  def sign_in_result(user)
    return Result.new(error: I18n.t('google_sign_in_user_not_found')) unless user
    return Result.new(error: I18n.t('google_sign_in_user_archived')) if user.archived_at? || user.account.archived_at?

    unless user.active_for_authentication?
      return Result.new(error: I18n.t("devise.failure.#{user.inactive_message}",
                                      default: I18n.t('google_sign_in_failed')))
    end

    Result.new(user:)
  end

  def provision_user(auth, email)
    account = Account.where(archived_at: nil).order(:id).first

    return unless account

    account.users.create!(email:, role: PROVISIONED_USER_ROLE, password: SecureRandom.base58(32),
                          confirmed_at: Time.current, **name_attrs(auth))
  rescue ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid
    User.find_by(email:)
  end

  # Replicates SetupController#create for the first admin: account, app URL,
  # e-sign certificate and fulltext search config. Runs under a lock and
  # re-checks that no user exists, so two concurrent callbacks can't both
  # create an admin.
  def bootstrap_admin(auth, email, app_url:)
    user = with_bootstrap_lock do
      next if User.exists?

      account = Account.create!(name: allowed_domain || email.split('@', 2).last,
                                timezone: 'UTC', locale: 'en-US')

      user = account.users.create!(email:, role: User::ADMIN_ROLE, password: SecureRandom.base58(32),
                                   confirmed_at: Time.current, **name_attrs(auth))

      account.encrypted_configs.create!(
        [
          { key: EncryptedConfig::APP_URL_KEY, value: ENV['APP_URL'].presence || app_url },
          { key: EncryptedConfig::ESIGN_CERTS_KEY, value: GenerateCertificate.call.transform_values(&:to_pem) }
        ]
      )

      account.account_configs.create!(key: :fulltext_search, value: true) if SearchEntry.table_exists?

      user
    end

    Docuseal.refresh_default_url_options! if user

    user
  end

  def with_bootstrap_lock(&)
    connection = ActiveRecord::Base.connection

    ActiveRecord::Base.transaction do
      case connection.adapter_name
      when /postg/i
        connection.execute("SELECT pg_advisory_xact_lock(#{BOOTSTRAP_LOCK_KEY})")
      when /mysql|trilogy/i
        connection.select_value("SELECT GET_LOCK('docuseal_google_bootstrap', 30)")
      end

      begin
        yield
      ensure
        connection.select_value("SELECT RELEASE_LOCK('docuseal_google_bootstrap')") if
          connection.adapter_name.match?(/mysql|trilogy/i)
      end
    end
  end

  def name_attrs(auth)
    info = auth&.info

    {
      first_name: info&.first_name.presence || info&.name.to_s.split.first,
      last_name: info&.last_name.presence || info&.name.to_s.split.drop(1).join(' ').presence
    }.compact
  end
end
