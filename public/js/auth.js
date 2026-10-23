/**
 * AegisRisk AI - Authentication & Session State Manager
 */

class AuthManager {
  constructor() {
    this.currentUser = null;
  }

  async init() {
    try {
      const res = await api.get('/auth/me');
      if (res.success && res.data?.user) {
        this.currentUser = res.data.user;
        this.renderUserUI();
      }
    } catch (err) {
      // Auto-login default demo merchant user if no session
      await this.login('merchant@fashionkart.in', 'Merchant@1234!');
    }
  }

  async login(email, password, totpCode) {
    try {
      const res = await api.post('/auth/login', { email, password, totp_code: totpCode });
      if (res.success && res.data?.tokens) {
        localStorage.setItem('aegis_access_token', res.data.tokens.accessToken);
        this.currentUser = res.data.user;
        this.renderUserUI();
        return { success: true, user: this.currentUser };
      }
      return { success: false, requires_2fa: res.requires_2fa };
    } catch (err) {
      return { success: false, error: err.message };
    }
  }

  async logout() {
    try {
      await api.post('/auth/logout', {});
    } catch (e) {}
    localStorage.removeItem('aegis_access_token');
    window.location.reload();
  }

  renderUserUI() {
    if (!this.currentUser) return;
    const nameEl = document.getElementById('display-user-name');
    const roleEl = document.getElementById('display-user-role');
    const avatarEl = document.getElementById('avatar-initials');

    if (nameEl) nameEl.textContent = this.currentUser.full_name || 'Rohan Malhotra';
    if (roleEl) roleEl.textContent = `${this.currentUser.merchant_name || 'Merchant'} (${this.currentUser.role})`;
    if (avatarEl) {
      const initials = (this.currentUser.full_name || 'RM').split(' ').map(n => n[0]).join('').toUpperCase().substring(0, 2);
      avatarEl.textContent = initials;
    }
  }
}

const auth = new AuthManager();
