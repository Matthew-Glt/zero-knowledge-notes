/* ── App Controller ──
   Auth flow, session management, view switching, MFA setup.
*/

(async () => {
    'use strict';

    const $ = (id) => document.getElementById(id);

    const dom = {
        loadingScreen:  $('loading-screen'),
        loginView:      $('login-view'),
        notesView:      $('notes-view'),

        loginForm:      $('login-form'),
        password:       $('password'),
        mfaSection:     $('mfa-section'),
        totpCode:       $('totp-code'),
        backupCode:     $('backup-code'),
        loginBtn:       $('login-btn'),
        loginError:     $('login-error'),

        setupForm:          $('setup-form'),
        setupPasswordForm:  $('setup-password-form'),
        setupPassword:      $('setup-password'),
        setupConfirm:       $('setup-confirm'),
        setupBtn:           $('setup-btn'),
        setupError:         $('setup-error'),

        totpSetupView:      $('totp-setup-view'),
        totpQrContainer:    $('totp-qr-container'),
        totpSecretText:     $('totp-secret-text'),
        totpVerifyCode:     $('totp-verify-code'),
        totpVerifyBtn:      $('totp-verify-btn'),
        totpSetupError:     $('totp-setup-error'),
        totpCloseBtn:       $('totp-close-btn'),
        backupCodesDisplay: $('backup-codes-display'),
        backupCodesList:    $('backup-codes-list'),
        backupCodesDone:    $('backup-codes-done'),

        notesList:      $('notes-list'),
        searchBar:      $('search-bar'),
        searchInput:    $('search-input'),
        searchToggleBtn: $('search-toggle-btn'),
        searchCloseBtn:  $('search-close-btn'),
        newNoteBtn:     $('new-note-btn'),
        logoutBtn:      $('logout-btn'),
        totpSetupBtn:   $('totp-setup-btn'),

        editorOverlay:  $('editor-overlay'),
        noteTitle:      $('note-title'),
        noteContent:    $('note-content'),
        notePreview:    $('note-preview'),
        noteStatus:     $('note-status'),
        notePinBtn:     $('note-pin-btn'),
        noteDeleteBtn:  $('note-delete-btn'),
        noteCloseBtn:   $('note-close-btn'),
        editTabBtn:     $('edit-tab-btn'),
        previewTabBtn:  $('preview-tab-btn'),
    };

    let encryptionKey = null;
    let wrappedKey = null;
    let encSalt = null;
    let authSalt = null;
    let totpEnabled = false;
    let authProof = null;  // cached after password step, used for MFA step

    const apiFetch = (path, opts) => fetch(NotesApi.url(path), opts);

    // ── Init ──

    async function init() {
        try {
            const resp = await apiFetch('/api/auth/status', { credentials: 'include' });
            if (resp.ok) {
                const data = await NotesApi.readJson(resp);
                if (data.authenticated) {
                    totpEnabled = data.totp_enabled;
                    const saved = getSecureSession();
                    if (saved) {
                        wrappedKey = saved.wrappedKey;
                        encSalt = saved.encSalt;
                        await deriveEncryptionKeyFromSession(saved.password);
                        showNotesView();
                        return;
                    }
                }
            }
        } catch (e) {
            // Not authenticated
        }
        showLoginView();
    }

    function saveSecureSession(password) {
        try {
            sessionStorage.setItem('notes_session', JSON.stringify({
                wrappedKey, encSalt, password
            }));
        } catch (e) {}
    }

    function getSecureSession() {
        try {
            const data = sessionStorage.getItem('notes_session');
            return data ? JSON.parse(data) : null;
        } catch { return null; }
    }

    function clearSecureSession() {
        try { sessionStorage.removeItem('notes_session'); } catch {}
    }

    // ── Key Derivation ──

    async function deriveEncryptionKeyFromSession(password) {
        const derivedKey = await Crypto.deriveKey(password, encSalt);
        encryptionKey = await Crypto.unwrapKey(wrappedKey, derivedKey);
        NotesUI.setEncryptionKey(encryptionKey);
    }

    // ── View Switching ──

    function showLoginView() {
        dom.loadingScreen.classList.add('hidden');
        dom.loginView.classList.remove('hidden');
        dom.notesView.classList.add('hidden');
        resetLoginForm();
        dom.password.focus();
    }

    function showNotesView() {
        dom.loadingScreen.classList.add('hidden');
        dom.loginView.classList.add('hidden');
        dom.notesView.classList.remove('hidden');
        NotesUI.loadNotes();
        updateTotpButton();
    }

    function resetLoginForm() {
        dom.mfaSection.classList.add('hidden');
        if (dom.totpCode) dom.totpCode.value = '';
        if (dom.backupCode) dom.backupCode.value = '';
        dom.loginError.classList.add('hidden');
        dom.loginBtn.textContent = 'Sign In';
        dom.loginBtn.disabled = false;
        totpEnabled = false;
        authProof = null;
    }

    // ── Login Flow (2-step if MFA enabled) ──

    dom.loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        dom.loginError.classList.add('hidden');
        dom.loginBtn.disabled = true;

        try {
            // If MFA section is visible, this is the MFA step
            if (!dom.mfaSection.classList.contains('hidden') && authProof) {
                await completeMfaStep();
                return;
            }

            // Step 1: Password verification
            const password = dom.password.value;
            if (!password) throw new Error('Enter your password');

            // Get salts
            const saltResp = await apiFetch('/api/auth/salt?_=' + Date.now());
            if (saltResp.status === 404) {
                dom.setupForm.classList.remove('hidden');
                dom.loginBtn.disabled = false;
                dom.loginBtn.textContent = 'Sign In';
                return;
            }
            if (!saltResp.ok) throw new Error('Could not connect to server');
            const saltData = await NotesApi.readJson(saltResp);
            authSalt = saltData.auth_salt;
            encSalt = saltData.enc_salt;

            // Compute auth proof
            authProof = await Crypto.computeAuthProof(password, authSalt);

            // Try login — if MFA is enabled, this will fail with 401
            const body = { auth_proof: authProof };
            const loginResp = await apiFetch('/api/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify(body)
            });

            if (loginResp.ok) {
                // No MFA — complete login
                const loginData = await NotesApi.readJson(loginResp);
                wrappedKey = loginData.wrapped_key;
                encSalt = loginData.enc_salt;
                totpEnabled = loginData.totp_enabled;

                await deriveEncryptionKeyFromSession(password);
                saveSecureSession(password);
                showNotesView();
                dom.password.value = '';
                return;
            }

            // Login failed — check if MFA is the reason
            const errBody = await NotesApi.readJson(loginResp);

            if (errBody && errBody.mfa_required) {
                // Password was correct but MFA code needed
                cachedPassword = password;
                dom.mfaSection.classList.remove('hidden');
                dom.loginBtn.textContent = 'Verify';
                dom.totpCode.focus();
                dom.loginBtn.disabled = false;
                return;
            }

            // Wrong password
            throw new Error('Incorrect password');

        } catch (e) {
            dom.loginError.textContent = e.message || 'Sign in failed';
            dom.loginError.classList.remove('hidden');
            dom.loginBtn.disabled = false;
            dom.loginBtn.textContent = 'Sign In';
        }
    });

    async function completeMfaStep() {
        dom.loginBtn.textContent = 'Verifying…';
        const totpCode = dom.totpCode ? dom.totpCode.value : '';
        const backupCode = dom.backupCode ? dom.backupCode.value : '';

        try {
            const body = { auth_proof: authProof };
            if (totpCode) body.totp_code = totpCode;
            if (backupCode) body.backup_code = backupCode;

            // Re-use the existing session by sending MFA codes
            const loginResp = await apiFetch('/api/auth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify(body)
            });

            if (!loginResp.ok) throw new Error('Invalid code');

            const loginData = await NotesApi.readJson(loginResp);
            wrappedKey = loginData.wrapped_key;
            encSalt = loginData.enc_salt;
            totpEnabled = loginData.totp_enabled;

            // Password was already cached from step 1
            const password = getPasswordFromSession();
            if (!password) throw new Error('Session expired, please sign in again');

            await deriveEncryptionKeyFromSession(password);
            saveSecureSession(password);
            showNotesView();
            dom.password.value = '';

        } catch (e) {
            dom.loginError.textContent = e.message || 'Verification failed';
            dom.loginError.classList.remove('hidden');
            dom.loginBtn.textContent = 'Verify';
            dom.loginBtn.disabled = false;
        }
    }

    // We need to cache the password between MFA steps — use a variable
    let cachedPassword = '';

    // Override the login handler to cache password

    // Patch into the form submit: before our handler runs, cache the password
    const origSubmit = dom.loginForm.addEventListener;
    dom.password.addEventListener('input', () => {
        cachedPassword = dom.password.value;
    });

    function getPasswordFromSession() {
        // First try the cached field value
        if (cachedPassword) return cachedPassword;
        // Fall back to sessionStorage
        const saved = getSecureSession();
        return saved ? saved.password : null;
    }

    // ── Setup Wizard ──

    dom.setupPasswordForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        dom.setupError.classList.add('hidden');
        dom.setupBtn.disabled = true;
        dom.setupBtn.textContent = 'Creating…';

        const password = dom.setupPassword.value;
        const confirm = dom.setupConfirm.value;

        if (password !== confirm) {
            dom.setupError.textContent = 'Passwords do not match';
            dom.setupError.classList.remove('hidden');
            dom.setupBtn.disabled = false;
            dom.setupBtn.textContent = 'Create Account';
            return;
        }

        if (password.length < 4) {
            dom.setupError.textContent = 'Password must be at least 4 characters';
            dom.setupError.classList.remove('hidden');
            dom.setupBtn.disabled = false;
            dom.setupBtn.textContent = 'Create Account';
            return;
        }

        try {
            const resp = await apiFetch('/api/setup', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password })
            });

            if (!resp.ok) {
                const data = await NotesApi.readJson(resp);
                throw new Error(data.error || 'Setup failed');
            }

            dom.setupForm.classList.add('hidden');
            dom.setupPasswordForm.reset();
            dom.setupError.textContent = 'Account created — sign in above';
            dom.setupError.style.color = 'var(--success)';
            dom.setupError.classList.remove('hidden');
            dom.password.focus();

        } catch (e) {
            dom.setupError.textContent = e.message || 'Setup failed';
            dom.setupError.style.color = '';
            dom.setupError.classList.remove('hidden');
        } finally {
            dom.setupBtn.disabled = false;
            dom.setupBtn.textContent = 'Create Account';
        }
    });

    // ── Sign Out ──

    dom.logoutBtn.addEventListener('click', async () => {
        try {
            await apiFetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
        } catch (e) {}
        clearSecureSession();
        encryptionKey = null;
        wrappedKey = null;
        showLoginView();
    });

    // ── TOTP / MFA Setup ──

    dom.totpSetupBtn.addEventListener('click', async () => {
        if (!totpEnabled) {
            try {
                const resp = await apiFetch('/api/totp/setup', {
                    method: 'POST',
                    credentials: 'include',
                });
                if (!resp.ok) {
                    let err = {};
                    try {
                        err = await NotesApi.readJson(resp);
                    } catch (_) {
                        err = { error: `Setup failed (HTTP ${resp.status})` };
                    }
                    throw new Error(err.error || 'Failed to start 2FA setup');
                }
                const data = await NotesApi.readJson(resp);

                dom.totpSecretText.textContent = data.secret || '';
                dom.backupCodesDisplay.classList.add('hidden');
                dom.totpQrContainer.innerHTML = '';

                const img = document.createElement('img');
                img.src = data.qr_code_png || (
                    'https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=' +
                    encodeURIComponent(data.uri || data.otp_auth_url || '')
                );
                img.alt = 'QR code';
                img.width = 200;
                img.height = 200;
                dom.totpQrContainer.appendChild(img);

                dom.loginView.classList.remove('hidden');
                dom.notesView.classList.add('hidden');
                dom.setupForm.classList.add('hidden');
                dom.totpSetupView.classList.remove('hidden');

            } catch (e) {
                console.error('TOTP setup failed:', e);
                alert(e.message || 'Could not open 2FA settings. Check server logs.');
            }
        } else {
            if (confirm('Disable two-factor authentication?')) {
                const resp = await apiFetch('/api/totp/disable', {
                    method: 'POST',
                    credentials: 'include',
                });
                if (resp.ok) {
                    totpEnabled = false;
                    updateTotpButton();
                } else {
                    alert('Could not disable 2FA');
                }
            }
        }
    });

    dom.totpVerifyBtn.addEventListener('click', async () => {
        dom.totpSetupError.classList.add('hidden');
        dom.totpVerifyBtn.disabled = true;

        const code = dom.totpVerifyCode.value.trim();

        if (!code || code.length !== 6) {
            dom.totpSetupError.textContent = 'Enter a valid 6-digit code';
            dom.totpSetupError.classList.remove('hidden');
            dom.totpVerifyBtn.disabled = false;
            return;
        }

        try {
            const verifyUrl = NotesApi.url('/api/totp/verify');
            console.debug('[2FA verify] calling', verifyUrl);
            const resp = await fetch(verifyUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({ totp_code: code }),
            });

            if (!resp.ok) {
                let errText;
                try {
                    const err = await resp.clone().json();
                    errText = err.error || `HTTP ${resp.status}`;
                } catch (_) {
                    errText = `Server returned ${resp.status}`;
                }
                throw new Error(errText);
            }

            const data = await NotesApi.readJson(resp);
            if (data.backup_codes && data.backup_codes.length) {
                dom.backupCodesList.textContent = data.backup_codes.join('\n');
                dom.backupCodesDisplay.classList.remove('hidden');
            } else {
                dom.backupCodesDisplay.classList.add('hidden');
            }
            totpEnabled = true;
            updateTotpButton();

            // Close the setup view, show notes, toast success
            dom.totpSetupView.classList.add('hidden');
            dom.loginView.classList.add('hidden');
            dom.notesView.classList.remove('hidden');
            showToast('2FA app added successfully ✅', 3000);

        } catch (e) {
            console.error('[2FA verify] error:', e.message);
            dom.totpSetupError.textContent = e.message || 'Verification failed';
            dom.totpSetupError.classList.remove('hidden');
            alert('2FA verification failed: ' + e.message);
        } finally {
            dom.totpVerifyBtn.disabled = false;
        }
    });

    dom.backupCodesDone.addEventListener('click', () => {
        dom.totpSetupView.classList.add('hidden');
        dom.loginView.classList.add('hidden');
        dom.notesView.classList.remove('hidden');
    });

    // ── Close TOTP setup overlay (X button) ──
    dom.totpCloseBtn.addEventListener('click', () => {
        dom.totpSetupView.classList.add('hidden');
        dom.loginView.classList.add('hidden');
        dom.notesView.classList.remove('hidden');
    });

    // ── Toast notification helper ──
    function showToast(message, duration = 3000) {
        const el = document.getElementById('toast');
        el.textContent = message;
        el.classList.remove('hidden');
        clearTimeout(el._timeout);
        el._timeout = setTimeout(() => el.classList.add('hidden'), duration);
    }

    function updateTotpButton() {
        dom.totpSetupBtn.textContent = totpEnabled ? '🔐' : '⚙';
    }

    // ── Fetch helper ──

    const originalFetch = window.fetch;
    window.fetch = function(url, options = {}) {
        if (typeof url === 'string' && url.startsWith('/')) {
            if (!options.credentials) options.credentials = 'include';
        }
        return originalFetch.call(this, url, options);
    };

    // ── Start ──

    NotesUI.init(dom);
    init();
})();
