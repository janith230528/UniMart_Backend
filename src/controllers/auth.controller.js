import jwt from 'jsonwebtoken';
import { OAuth2Client } from 'google-auth-library';
import authService from '../services/auth.service.js';
import { evidenceLink } from '../services/verificationStorage.service.js';

function isAllowedAppRedirect(uri) {
  if (typeof uri !== 'string' || !uri.trim()) return false;
  return /^(exp:\/\/|exps:\/\/|unimart:\/\/|http:\/\/localhost(:\d+)?\/|https:\/\/)/i.test(uri.trim());
}

function appendQueryParams(baseUri, params) {
  const sep = baseUri.includes('?') ? '&' : '?';
  const qs = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
    .join('&');
  return qs ? `${baseUri}${sep}${qs}` : baseUri;
}

function getGoogleCallbackUrl(req) {
  const base =
    (process.env.BACKEND_PUBLIC_URL || `${req.protocol}://${req.get('host')}`).replace(/\/+$/, '');
  return `${base}/api/auth/google/callback`;
}

class AuthController {
  async verificationDocument(req, res) {
    try {
      const reference =
        req.user.providerProfile?.verificationDocUrl ||
        req.user.userProfile?.studentEvidenceUrl;
      const url = await evidenceLink(req.user.id, reference, false);
      res.set('Cache-Control', 'private, no-store');
      return res.json({ status: 'success', data: { url } });
    } catch (error) {
      return res.status(error.statusCode || 500).json({ status: 'error', message: 'Could not open your verification document.' });
    }
  }

  /**
   * Handle user login request
   * POST /api/auth/login
   */
  async login(req, res) {
    try {
      const { email, password } = req.body;

      if (!email || !password) {
        return res.status(400).json({
          status: 'error',
          message: 'Please provide both email and password.',
        });
      }

      const result = await authService.login({ email, password });

      return res.status(200).json({
        status: 'success',
        message: 'Login successful',
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Internal server error during login',
      });
    }
  }

  /**
   * Handle Google OAuth Sign-In / Sign-Up
   * POST /api/auth/google
   */
  async googleLogin(req, res) {
    try {
      const { idToken, role, providerType } = req.body || {};

      if (!idToken || typeof idToken !== 'string') {
        return res.status(400).json({
          status: 'error',
          message: 'Google idToken is required.',
        });
      }

      const result = await authService.googleLogin({ idToken, role, providerType });

      return res.status(200).json({
        status: 'success',
        message: result.isNewUser ? 'Account created with Google' : 'Google login successful',
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Internal server error during Google Sign-In',
      });
    }
  }

  /**
   * Start Google OAuth 2.0 Authorization Code flow (works cleanly with Expo Go via HTTPS callback)
   * GET /api/auth/google/start?redirect_uri=...&role=...&providerType=...
   */
  async googleAuthStart(req, res) {
    try {
      const clientId = process.env.GOOGLE_CLIENT_ID;
      const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
      if (!clientId || !clientSecret) {
        return res.status(500).send('Google OAuth is not fully configured on the server.');
      }

      const redirectUri = typeof req.query.redirect_uri === 'string' ? req.query.redirect_uri.trim() : '';
      if (!isAllowedAppRedirect(redirectUri)) {
        return res.status(400).send('Invalid redirect_uri parameter.');
      }

      const role = typeof req.query.role === 'string' ? req.query.role : 'USER';
      const providerType = typeof req.query.providerType === 'string' ? req.query.providerType : null;

      const jwtSecret = process.env.JWT_SECRET || 'unimart_default_jwt_secret';
      const state = jwt.sign({ redirectUri, role, providerType }, jwtSecret, { expiresIn: '10m' });

      const callbackUrl = getGoogleCallbackUrl(req);
      const oauthClient = new OAuth2Client(clientId, clientSecret, callbackUrl);
      const authUrl = oauthClient.generateAuthUrl({
        access_type: 'online',
        scope: ['openid', 'email', 'profile'],
        prompt: 'select_account',
        state,
      });

      return res.redirect(authUrl);
    } catch (error) {
      return res.status(500).send(error.message || 'Failed to start Google Sign-In.');
    }
  }

  /**
   * Google OAuth 2.0 HTTPS Callback -> exchanges code, signs in/up user, redirects back to Expo app
   * GET /api/auth/google/callback?code=...&state=...
   */
  async googleAuthCallback(req, res) {
    const jwtSecret = process.env.JWT_SECRET || 'unimart_default_jwt_secret';
    let stateData = null;

    try {
      if (typeof req.query.state !== 'string') {
        return res.status(400).send('Missing OAuth state.');
      }
      stateData = jwt.verify(req.query.state, jwtSecret);
    } catch {
      return res.status(400).send('Invalid or expired OAuth session. Please try again.');
    }

    const { redirectUri, role, providerType } = stateData || {};
    if (!isAllowedAppRedirect(redirectUri)) {
      return res.status(400).send('Invalid redirect target.');
    }

    if (req.query.error) {
      return res.redirect(
        appendQueryParams(redirectUri, { error: String(req.query.error) })
      );
    }

    const code = typeof req.query.code === 'string' ? req.query.code : '';
    if (!code) {
      return res.redirect(
        appendQueryParams(redirectUri, { error: 'Google did not return an authorization code.' })
      );
    }

    try {
      const clientId = process.env.GOOGLE_CLIENT_ID;
      const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
      const callbackUrl = getGoogleCallbackUrl(req);
      const oauthClient = new OAuth2Client(clientId, clientSecret, callbackUrl);

      const { tokens } = await oauthClient.getToken(code);
      if (!tokens?.id_token) {
        throw new Error('Google did not return an ID token.');
      }

      const result = await authService.googleLogin({
        idToken: tokens.id_token,
        role: role || 'USER',
        providerType: providerType || null,
      });

      return res.redirect(
        appendQueryParams(redirectUri, {
          token: result.token,
          isNewUser: result.isNewUser ? '1' : '0',
        })
      );
    } catch (error) {
      return res.redirect(
        appendQueryParams(redirectUri, {
          error: error.message || 'Google Sign-In failed.',
        })
      );
    }
  }

  /**
   * Handle admin-only login request for the UniMart Admin Panel
   * POST /api/auth/admin/login
   */
  async adminLogin(req, res) {
    try {
      const { email, password } = req.body || {};

      if (!email || !password) {
        return res.status(400).json({
          status: 'error',
          message: 'Please provide both email and password.',
        });
      }

      const result = await authService.login({
        email,
        password,
        requiredRole: 'ADMIN',
      });

      return res.status(200).json({
        status: 'success',
        message: 'Admin login successful',
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Internal server error during admin login',
      });
    }
  }

  /**
   * Send a 6-digit email verification OTP before registration
   * POST /api/auth/send-verification-otp
   */
  async sendVerificationOtp(req, res) {
    try {
      const { email } = req.body || {};

      if (!email) {
        return res.status(400).json({
          status: 'error',
          message: 'Please provide an email address.',
        });
      }

      const result = await authService.sendVerificationOtp(email);

      return res.status(200).json({
        status: 'success',
        message: result.message,
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Failed to send verification code.',
      });
    }
  }

  /**
   * Handle user registration request
   * POST /api/auth/register
   */
  async register(req, res) {
    try {
      const { email, password, contactNumber, role, providerType, verificationData, otpCode } = req.body || {};

      if (!email || !password) {
        return res.status(400).json({
          status: 'error',
          message: 'Please provide both email and password.',
        });
      }

      const result = await authService.register({
        email,
        password,
        contactNumber,
        role,
        providerType,
        verificationData,
        otpCode,
      });

      return res.status(201).json({
        status: 'success',
        message: 'Account registered successfully',
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Internal server error during registration',
      });
    }
  }

  /**
   * Handle get current authenticated user profile
   * GET /api/auth/me
   */
  async getMe(req, res) {
    try {
      return res.status(200).json({
        status: 'success',
        data: {
          user: req.user,
        },
      });
    } catch (error) {
      return res.status(500).json({
        status: 'error',
        message: 'Internal server error',
      });
    }
  }

  /**
   * Update authenticated user profile details
   * PUT /api/auth/profile
   */
  async updateProfile(req, res) {
    try {
      const userId = req.user.id;
      const result = await authService.updateProfile(userId, req.body, req.file);
      return res.status(200).json({
        status: 'success',
        message: 'Profile updated successfully',
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Internal server error during profile update',
      });
    }
  }

  /**
   * Upload and replace the authenticated user's profile photo
   * POST /api/auth/profile/photo
   */
  async updateProfilePhoto(req, res) {
    if (!req.file) {
      return res.status(400).json({
        status: 'error',
        message: 'Select a profile photo to upload.',
      });
    }

    try {
      const result = await authService.updateProfilePhoto(req.user.id, req.file);
      return res.status(200).json({
        status: 'success',
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      if (statusCode >= 500) {
        console.error('Failed to replace profile photo:', error.message);
      }
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Failed to replace profile photo.',
      });
    }
  }

  /**
   * Request a 6-digit password reset verification code
   * POST /api/auth/forgot-password
   */
  async forgotPassword(req, res) {
    try {
      const { email } = req.body || {};

      if (!email) {
        return res.status(400).json({
          status: 'error',
          message: 'Please provide your registered email address.',
        });
      }

      const result = await authService.requestPasswordReset(email);

      return res.status(200).json({
        status: 'success',
        message: result.message,
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 500;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Failed to process password reset request.',
      });
    }
  }

  /**
   * Verify the 6-digit OTP code
   * POST /api/auth/verify-reset-code
   */
  async verifyResetCode(req, res) {
    try {
      const { email, code } = req.body || {};

      if (!email || !code) {
        return res.status(400).json({
          status: 'error',
          message: 'Both email address and 6-digit verification code are required.',
        });
      }

      const result = await authService.verifyResetCode(email, code);

      return res.status(200).json({
        status: 'success',
        message: result.message,
        data: result,
      });
    } catch (error) {
      const statusCode = error.statusCode || 400;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Verification code is invalid or has expired.',
      });
    }
  }

  /**
   * Set new password using verified session
   * POST /api/auth/reset-password
   */
  async resetPassword(req, res) {
    try {
      const { email, newPassword, resetToken, code } = req.body || {};

      if (!email || !newPassword) {
        return res.status(400).json({
          status: 'error',
          message: 'Email and new password are required.',
        });
      }

      const result = await authService.resetPassword({
        email,
        newPassword,
        resetToken,
        code,
      });

      return res.status(200).json({
        status: 'success',
        message: result.message,
      });
    } catch (error) {
      const statusCode = error.statusCode || 400;
      return res.status(statusCode).json({
        status: 'error',
        message: error.message || 'Failed to reset password.',
      });
    }
  }
}

export default new AuthController();
