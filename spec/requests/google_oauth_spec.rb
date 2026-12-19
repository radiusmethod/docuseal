# frozen_string_literal: true

require 'open3'

RSpec.describe 'Google OAuth sign-in' do
  let(:google_env) { { 'GOOGLE_ALLOWED_DOMAIN' => 'radiusmethod.com' } }
  let(:account) { create(:account) }

  around do |example|
    saved = %w[GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET GOOGLE_ALLOWED_DOMAIN GOOGLE_AUTO_PROVISION
               DISABLE_PASSWORD_LOGIN APP_URL].index_with { |key| ENV.fetch(key, nil) }

    google_env.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }

    OmniAuth.config.test_mode = true

    example.run
  ensure
    OmniAuth.config.test_mode = false
    OmniAuth.config.mock_auth[:google_oauth2] = nil

    saved.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }
  end

  # Bootstrap memoizes the app URL it saved; drop it so the rolled-back value
  # doesn't leak into later specs.
  after { Docuseal.refresh_default_url_options! }

  def email(local, domain = 'radiusmethod.com')
    "#{local}@#{domain}"
  end

  def google_auth(email:, verified: true, hosted_domain: 'radiusmethod.com')
    OmniAuth::AuthHash.new(
      provider: 'google_oauth2',
      uid: SecureRandom.hex,
      info: { email:, name: 'Jane Doe', first_name: 'Jane', last_name: 'Doe' },
      extra: { raw_info: { sub: SecureRandom.hex, email:, email_verified: verified, hd: hosted_domain }.compact }
    )
  end

  def sign_in_with_google(**)
    OmniAuth.config.mock_auth[:google_oauth2] = google_auth(**)

    post '/auth/google_oauth2'

    expect(response).to redirect_to('/auth/google_oauth2/callback')

    follow_redirect!
  end

  # Reads the Warden session instead of calling current_user, which would run
  # the authentication strategies again with the request params.
  def signed_in_user
    User.find_by(id: session['warden.user.user.key']&.first&.first)
  end

  it 'routes the OmniAuth request and callback phases under /auth' do
    expect(Rails.application.routes.url_helpers.user_google_oauth2_omniauth_authorize_path)
      .to eq('/auth/google_oauth2')
    expect(Rails.application.routes.url_helpers.user_google_oauth2_omniauth_callback_path)
      .to eq('/auth/google_oauth2/callback')
  end

  describe 'with an existing user' do
    let!(:user) { create(:user, account:, email: email('jane')) }

    it 'signs in an active user from the allowed domain' do
      sign_in_with_google(email: email('jane'))

      expect(response).to redirect_to(root_path)
      expect(signed_in_user).to eq(user)
    end

    it 'matches the email case-insensitively' do
      sign_in_with_google(email: email('JANE', 'RadiusMethod.com'))

      expect(signed_in_user).to eq(user)
    end

    it 'signs in without the OTP step when 2FA is enabled' do
      user.update!(otp_required_for_login: true, otp_secret: User.generate_otp_secret)

      sign_in_with_google(email: email('jane'))

      expect(signed_in_user).to eq(user)
    end

    it 'rejects an unverified email' do
      sign_in_with_google(email: email('jane'), verified: false)

      expect(response).to redirect_to(new_user_session_path)
      expect(flash[:alert]).to eq(I18n.t('google_sign_in_email_not_verified'))
      expect(signed_in_user).to be_nil
    end

    it 'accepts the string "true" for email_verified' do
      sign_in_with_google(email: email('jane'), verified: 'true')

      expect(signed_in_user).to eq(user)
    end

    it 'rejects an email outside GOOGLE_ALLOWED_DOMAIN' do
      create(:user, account:, email: email('jane', 'example.com'))

      sign_in_with_google(email: email('jane', 'example.com'), hosted_domain: 'example.com')

      expect(response).to redirect_to(new_user_session_path)
      expect(flash[:alert]).to eq(I18n.t('google_sign_in_domain_not_allowed'))
      expect(signed_in_user).to be_nil
    end

    it 'rejects a subdomain lookalike' do
      sign_in_with_google(email: email('jane', 'evil.radiusmethod.com'), hosted_domain: 'evil.radiusmethod.com')

      expect(flash[:alert]).to eq(I18n.t('google_sign_in_domain_not_allowed'))
      expect(signed_in_user).to be_nil
    end

    it 'rejects a consumer Google account without the Workspace hd claim' do
      sign_in_with_google(email: email('jane'), hosted_domain: nil)

      expect(flash[:alert]).to eq(I18n.t('google_sign_in_domain_not_allowed'))
      expect(signed_in_user).to be_nil
    end

    it 'rejects an archived user' do
      user.update!(archived_at: Time.current)

      sign_in_with_google(email: email('jane'))

      expect(response).to redirect_to(new_user_session_path)
      expect(flash[:alert]).to eq(I18n.t('google_sign_in_user_archived'))
      expect(signed_in_user).to be_nil
    end

    it 'rejects a user whose account is archived' do
      account.update!(archived_at: Time.current)

      sign_in_with_google(email: email('jane'))

      expect(flash[:alert]).to eq(I18n.t('google_sign_in_user_archived'))
      expect(signed_in_user).to be_nil
    end

    it 'rejects a locked user' do
      user.lock_access!(send_instructions: false)

      sign_in_with_google(email: email('jane'))

      expect(response).to redirect_to(new_user_session_path)
      expect(signed_in_user).to be_nil
    end

    it 'rejects an uninvited user when auto-provisioning is off' do
      expect do
        sign_in_with_google(email: email('newbie'))
      end.not_to change(User, :count)

      expect(response).to redirect_to(new_user_session_path)
      expect(flash[:alert]).to eq(I18n.t('google_sign_in_user_not_found'))
      expect(signed_in_user).to be_nil
    end

    context 'without GOOGLE_ALLOWED_DOMAIN' do
      let(:google_env) { { 'GOOGLE_ALLOWED_DOMAIN' => nil } }

      it 'signs in an existing user from any domain' do
        other = create(:user, account:, email: email('bob', 'example.com'))

        sign_in_with_google(email: email('bob', 'example.com'), hosted_domain: nil)

        expect(signed_in_user).to eq(other)
      end
    end

    context 'with GOOGLE_AUTO_PROVISION=true' do
      let(:google_env) { { 'GOOGLE_ALLOWED_DOMAIN' => 'radiusmethod.com', 'GOOGLE_AUTO_PROVISION' => 'true' } }

      it 'creates a least-privileged user in the existing account' do
        expect do
          sign_in_with_google(email: email('newbie'))
        end.to change(User, :count).by(1)

        new_user = User.find_by!(email: email('newbie'))

        expect(new_user.account).to eq(account)
        expect(new_user.role).to eq(GoogleOauth::PROVISIONED_USER_ROLE)
        expect(new_user.role).not_to eq(User::ADMIN_ROLE)
        expect([new_user.first_name, new_user.last_name]).to eq(%w[Jane Doe])
        expect(signed_in_user).to eq(new_user)
      end

      it 'still rejects other domains' do
        expect do
          sign_in_with_google(email: email('newbie', 'example.com'), hosted_domain: 'example.com')
        end.not_to change(User, :count)
      end

      it 'does not recreate an archived user' do
        user.update!(archived_at: Time.current)

        expect do
          sign_in_with_google(email: email('jane'))
        end.not_to change(User, :count)

        expect(signed_in_user).to be_nil
      end
    end
  end

  describe 'initial admin bootstrap' do
    it 'creates the account and admin like /setup when no users exist' do
      expect do
        sign_in_with_google(email: email('admin'))
      end.to change(User, :count).from(0).to(1).and change(Account, :count).by(1)

      admin = User.find_by!(email: email('admin'))

      expect(admin.role).to eq(User::ADMIN_ROLE)
      expect(admin.account.name).to eq('radiusmethod.com')
      expect(admin.account.encrypted_configs.find_by(key: EncryptedConfig::APP_URL_KEY).value)
        .to eq('http://www.example.com')
      expect(admin.account.encrypted_configs.find_by(key: EncryptedConfig::ESIGN_CERTS_KEY).value).to be_present
      expect(signed_in_user).to eq(admin)
    end

    it 'uses APP_URL when it is set' do
      ENV['APP_URL'] = 'https://sign.radiusmethod.com'

      sign_in_with_google(email: email('admin'))

      expect(EncryptedConfig.find_by(key: EncryptedConfig::APP_URL_KEY).value).to eq('https://sign.radiusmethod.com')
    end

    it 'does not bootstrap from another domain' do
      expect do
        sign_in_with_google(email: email('admin', 'example.com'), hosted_domain: 'example.com')
      end.not_to change(User, :count)

      expect(response).to redirect_to(setup_index_path)
    end

    it 'does not create a second admin once a user exists' do
      sign_in_with_google(email: email('admin'))
      delete destroy_user_session_path

      expect do
        sign_in_with_google(email: email('second'))
      end.not_to change(User, :count)

      expect(flash[:alert]).to eq(I18n.t('google_sign_in_user_not_found'))
    end

    it 'closes the password setup form' do
      get setup_index_path

      expect(response.body).to include('set_up_with_google')
      expect(response.body).not_to include('user[password]')

      expect do
        post setup_index_path, params: {
          user: { first_name: 'A', last_name: 'B', email: email('stranger', 'example.com'), password: 'password123' },
          account: { name: 'Stranger', timezone: 'UTC' },
          encrypted_config: { value: 'https://example.com' }
        }
      end.not_to change(User, :count)

      expect(response).to redirect_to(setup_index_path)
    end

    context 'without GOOGLE_ALLOWED_DOMAIN' do
      let(:google_env) { { 'GOOGLE_ALLOWED_DOMAIN' => nil } }

      it 'leaves setup to the password form' do
        expect do
          sign_in_with_google(email: email('admin', 'example.com'), hosted_domain: nil)
        end.not_to change(User, :count)

        expect(response).to redirect_to(setup_index_path)

        get setup_index_path

        expect(response.body).to include('user[password]')
        expect(response.body).not_to include('set_up_with_google')
      end
    end
  end

  describe 'sign-in page' do
    before { create(:user, account:) }

    it 'shows the Google button and the source code link' do
      get new_user_session_path

      expect(response.body).to include('sign_in_with_google')
      expect(response.body).to include('user[password]')
      expect(response.body).to include(Docuseal::SOURCE_CODE_URL)
    end
  end

  describe 'with DISABLE_PASSWORD_LOGIN=true' do
    let(:google_env) { { 'GOOGLE_ALLOWED_DOMAIN' => 'radiusmethod.com', 'DISABLE_PASSWORD_LOGIN' => 'true' } }
    let!(:user) { create(:user, account:, email: email('jane'), password: 'strong_password') }

    it 'hides the password form' do
      get new_user_session_path

      expect(response.body).to include('sign_in_with_google')
      expect(response.body).not_to include('user[password]')
      expect(response.body).not_to include(new_user_password_path)
    end

    it 'rejects password sign-in' do
      post user_session_path, params: { user: { email: user.email, password: 'strong_password' } }

      expect(response).to redirect_to(new_user_session_path)
      expect(flash[:alert]).to eq(I18n.t('password_sign_in_is_disabled_sign_in_with_google'))
      expect(signed_in_user).to be_nil
    end

    it 'rejects password reset requests' do
      post user_password_path, params: { user: { email: user.email } }

      expect(response).to redirect_to(new_user_session_path)
      expect(user.reload.reset_password_token).to be_nil
    end

    it 'rejects invitation password links' do
      token = user.send(:set_reset_password_token)

      get invitation_path(reset_password_token: token)

      expect(response).to redirect_to(new_user_session_path)

      put invitation_path, params: { user: { reset_password_token: token, password: 'new_password1',
                                             password_confirmation: 'new_password1' } }

      expect(response).to redirect_to(new_user_session_path)
      expect(user.reload.valid_password?('strong_password')).to be(true)
      expect(signed_in_user).to be_nil
    end

    it 'still allows Google sign-in' do
      sign_in_with_google(email: email('jane'))

      expect(signed_in_user).to eq(user)
    end

    context 'when Google OAuth is not configured' do
      before { allow(GoogleOauth).to receive(:enabled?).and_return(false) }

      it 'ignores the flag so password sign-in keeps working' do
        post user_session_path, params: { user: { email: user.email, password: 'strong_password' } }

        expect(response).to redirect_to(root_path)
        expect(signed_in_user).to eq(user)
      end
    end
  end

  describe 'when Google OAuth is disabled' do
    before do
      create(:user, account:, email: email('jane'))

      allow(GoogleOauth).to receive(:enabled?).and_return(false)
    end

    it 'does not show the Google button' do
      get new_user_session_path

      expect(response.body).not_to include('sign_in_with_google')
      expect(response.body).to include('user[password]')
    end

    it 'does not run the request phase' do
      expect { post '/auth/google_oauth2' }.to raise_error(ActionController::RoutingError)
    end

    it 'does not run the callback' do
      OmniAuth.config.mock_auth[:google_oauth2] = google_auth(email: email('jane'))

      expect { get '/auth/google_oauth2/callback' }.to raise_error(ActionController::RoutingError)
    end
  end

  it 'adds no OmniAuth routes or model module when the env vars are absent at boot' do
    script = <<~RUBY
      routes = Rails.application.routes.routes.map { |r| r.path.spec.to_s }
      puts({ omniauthable: User.devise_modules.include?(:omniauthable),
             auth_routes: routes.grep(%r{\\A/auth/}) }.to_json)
    RUBY

    output, status = Open3.capture2e({ 'GOOGLE_CLIENT_ID' => nil, 'GOOGLE_CLIENT_SECRET' => nil },
                                     Rails.root.join('bin/rails').to_s, 'runner', script)

    expect(status).to be_success, output

    expect(JSON.parse(output.lines.last)).to eq('omniauthable' => false, 'auth_routes' => [])
  end
end
