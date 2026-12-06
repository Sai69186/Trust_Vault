import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { ShieldLockIcon } from '../components/Icons.jsx';
import { LoadingState, StatusMessage } from '../components/UiFeedback.jsx';
import { WaveInput } from '../components/WaveInput.jsx';

export function SecuritySettings() {
  const navigate = useNavigate();

  const [loading, setLoading] = useState(true);
  const [enabled, setEnabled] = useState(false);
  const [setupData, setSetupData] = useState(null);
  const [verifyCode, setVerifyCode] = useState('');
  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  useEffect(() => {
    let active = true;
    async function loadMfaStatus() {
      try {
        const data = await apiFetch('/api/auth/mfa/status');
        if (active) {
          setEnabled(Boolean(data?.enabled));
        }
      } catch (err) {
        if (!active) return;
        if (err.status === 401) {
          navigate('/login', { replace: true });
          return;
        }
        setError(err.message);
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    loadMfaStatus();
    return () => {
      active = false;
    };
  }, [navigate]);

  async function handleStartSetup() {
    setError('');
    setSuccess('');
    setBusy(true);
    try {
      const data = await apiFetch('/api/auth/mfa/setup', { method: 'POST' });
      setSetupData(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyEnable(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    setBusy(true);
    try {
      await apiFetch('/api/auth/mfa/verify', {
        method: 'POST',
        body: { code: verifyCode.trim() },
      });
      setEnabled(true);
      setSetupData(null);
      setVerifyCode('');
      setSuccess('Two-factor authentication (TOTP) is now enabled on your account.');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDisable(e) {
    e.preventDefault();
    setError('');
    setSuccess('');
    setBusy(true);
    try {
      await apiFetch('/api/auth/mfa/disable', {
        method: 'POST',
        body: { password: disablePassword, code: disableCode.trim() },
      });
      setEnabled(false);
      setDisablePassword('');
      setDisableCode('');
      setSuccess('Two-factor authentication has been disabled.');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Account Security (2FA)</h1>
          <p className="page-subtitle">
            Protect logins with a time-based 6-digit authenticator code (RFC 6238 TOTP).
          </p>
        </div>
        <Link to="/documents" className="btn btn-secondary">
          Back to My documents
        </Link>
      </div>

      <section className="card">
        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />
        <StatusMessage type="success" message={success} onDismiss={() => setSuccess('')} />

        {loading ? (
          <LoadingState message="Loading 2FA settings..." />
        ) : enabled ? (
          <>
            <p>
              <span className="badge badge-download">
                <ShieldLockIcon size={13} /> 2FA Enabled
              </span>
            </p>
            <p className="page-subtitle">
              Your account requires a 6-digit authenticator code on every sign-in.
            </p>

            <form onSubmit={handleDisable} noValidate>
              <div className="form-group">
                <WaveInput
                  id="mfa-disable-password"
                  type="password"
                  label="Current Password"
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <WaveInput
                  id="mfa-disable-code"
                  label="6-digit Authenticator Code"
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value)}
                  maxLength={6}
                  required
                />
              </div>
              <button type="submit" className="btn-danger" disabled={busy}>
                {busy ? 'Disabling...' : 'Disable 2FA'}
              </button>
            </form>
          </>
        ) : (
          <>
            <p>
              <span className="badge badge-view">2FA Not Enabled</span>
            </p>
            {!setupData ? (
              <button type="button" onClick={handleStartSetup} disabled={busy}>
                {busy ? 'Generating secret...' : 'Enable Authenticator 2FA'}
              </button>
            ) : (
              <form onSubmit={handleVerifyEnable} noValidate>
                <p>
                  Add this secret key to Google Authenticator, Authy, 1Password, or any TOTP app:
                </p>
                <p>
                  <strong>Secret:</strong> <code>{setupData.secret}</code>
                </p>
                <p className="field-hint">
                  <code>{setupData.otpauthUri}</code>
                </p>

                <div className="form-group">
                  <WaveInput
                    id="mfa-verify-code"
                    label="6-digit Verification Code"
                    value={verifyCode}
                    onChange={(e) => setVerifyCode(e.target.value)}
                    maxLength={6}
                    required
                  />
                </div>

                <div className="actions-bar">
                  <button type="submit" disabled={busy}>
                    {busy ? 'Verifying...' : 'Verify & Activate 2FA'}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={busy}
                    onClick={() => {
                      setSetupData(null);
                      setVerifyCode('');
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </>
        )}
      </section>
    </>
  );
}
