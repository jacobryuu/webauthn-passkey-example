import React, { useState } from 'react';
import {
  startRegistration,
  startAuthentication,
} from '@simplewebauthn/browser';
import './App.css';

function App() {
  const [username, setUsername] = useState('');
  const [message, setMessage] = useState('');

  const handleRegister = async () => {
    try {
      setMessage('Starting registration...');
      const resp = await fetch('http://localhost:3002/register_start', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ username }),
      });

      if (!resp.ok) {
        const errorText = await resp.text();
        setMessage(`Registration start failed: ${errorText}`);
        return;
      }

      const body = await resp.json();
      // Prefer the full options object. Handle common wrapper shapes:
      // - { publicKey: { ... } }
      // - { challenge: { ... } }
      // - { ... } (already options)
      let options = body;
      if (body.publicKey) options = body.publicKey;
      else if (body.challenge && typeof body.challenge === 'object') options = body.challenge;

      console.log('register response body:', body);
      console.log('register options to pass to startRegistration:', options);

      // Helper: convert ArrayBuffer/Uint8Array to base64url string
      const bufferToBase64url = (buf) => {
        try {
          const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
          let binary = '';
          for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
          const b64 = btoa(binary);
          return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        } catch (err) {
          console.error('Failed to convert buffer to base64url', err, buf);
          return null;
        }
      };

      // Provide sensible defaults if server omitted pubKeyCredParams
      if (!options.pubKeyCredParams || !Array.isArray(options.pubKeyCredParams) || options.pubKeyCredParams.length === 0) {
        console.warn('Server response missing pubKeyCredParams — injecting defaults');
        options.pubKeyCredParams = [
          { type: 'public-key', alg: -7 }, // ES256
          { type: 'public-key', alg: -257 }, // RS256
        ];
      }

      // Ensure `user.id` is a base64url string (some servers may send ArrayBuffer)
      if (options.user && options.user.id && typeof options.user.id !== 'string') {
        const converted = bufferToBase64url(options.user.id);
        if (converted) options.user.id = converted;
      }

      // Ensure `challenge` is a base64url string
      if (options.challenge && typeof options.challenge !== 'string') {
        const converted = bufferToBase64url(options.challenge);
        if (converted) options.challenge = converted;
      }

      // Final sanity check
      if (!options || !options.pubKeyCredParams || options.pubKeyCredParams.length === 0) {
        console.error('Invalid registration options, missing pubKeyCredParams after fallback', options);
        setMessage('Server response missing `pubKeyCredParams`. Check server response in console.');
        return;
      }
      // Ensure `rp` exists (required)
      if (!options.rp || typeof options.rp !== 'object') {
        console.warn('Server response missing rp — injecting defaults');
        options.rp = {
          name: document.title || 'Passkey Demo',
          id: window.location.hostname,
        };
      } else {
        if (!options.rp.name) options.rp.name = document.title || 'Passkey Demo';
        if (!options.rp.id) options.rp.id = window.location.hostname;
      }

      // Ensure `user` has required fields; inject from `username` when possible
      if (!options.user) {
        console.warn('Server response missing user — injecting from username');
        const idB64 = bufferToBase64url(new TextEncoder().encode(username));
        options.user = {
          id: idB64 || 'ZmFrZV91c2Vy',
          name: username || 'user',
          displayName: username || 'User',
        };
      } else {
        if (!options.user.displayName) options.user.displayName = options.user.name || username || 'User';
        if (!options.user.name) options.user.name = options.user.displayName || username || 'user';
      }

      if (!options.user || !options.user.id) {
        console.error('Invalid registration options, missing user.id', options);
        setMessage('Server response missing `user.id`. Check server response in console.');
        return;
      }

      setMessage('Challenge received, awaiting user interaction...');

      const attestation = await startRegistration(options);

      // Serialize credential to JSON-friendly shape (base64url encode ArrayBuffers)
      const credentialToJSON = (cred) => {
        const toB64 = (buf) => {
          if (!buf && buf !== 0) return '';
          if (typeof buf === 'string') return buf;
          try {
            const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
            let binary = '';
            for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
            const b64 = btoa(binary);
            return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          } catch (err) {
            console.error('Failed to convert buffer to base64url', err, buf);
            return '';
          }
        };

        const rawIdVal = cred.rawId || cred.id || '';

        return {
          id: cred.id || '',
          rawId: toB64(rawIdVal),
          type: cred.type || 'public-key',
          response: {
            clientDataJSON: cred.response ? toB64(cred.response.clientDataJSON) : '',
            attestationObject: cred.response ? toB64(cred.response.attestationObject) : '',
          },
          clientExtensionResults: (cred.getClientExtensionResults && cred.getClientExtensionResults()) || cred.clientExtensionResults || {},
        };
      };
      setMessage('Registration ceremony complete, finishing registration...');

      const verificationResp = await fetch('http://localhost:3002/register_finish', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          credential: credentialToJSON(attestation),
          username: username,
          user_id: (options && options.user && options.user.id) || null,
        }),
      });

      if (verificationResp.ok) {
        setMessage('Registration successful!');
      } else {
        const errorText = await verificationResp.text();
        setMessage(`Registration failed: ${errorText}`);
      }
    } catch (e) {
      setMessage(`An error occurred: ${e.message}`);
    }
  };

  const handleLogin = async () => {
    try {
      setMessage('Starting login...');
      const resp = await fetch('http://localhost:3002/login_start', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ username }),
      });

      if (!resp.ok) {
        const errorText = await resp.text();
        setMessage(`Login start failed: ${errorText}`);
        return;
      }

      const body = await resp.json();
      let options = body;
      if (body.publicKey) options = body.publicKey;
      else if (body.challenge && typeof body.challenge === 'object') options = body.challenge;

      console.log('login response body:', body);
      console.log('login options to pass to startAuthentication:', options);

      const bufferToBase64url = (buf) => {
        try {
          const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
          let binary = '';
          for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
          const b64 = btoa(binary);
          return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        } catch (err) {
          console.error('Failed to convert buffer to base64url', err, buf);
          return null;
        }
      };

      if (options.challenge && typeof options.challenge !== 'string') {
        const converted = bufferToBase64url(options.challenge);
        if (converted) options.challenge = converted;
      }

      if (!options || !options.challenge) {
        console.error('Invalid authentication options, missing challenge', options);
        setMessage('Server response missing `challenge`. Check server response in console.');
        return;
      }

      setMessage('Challenge received, awaiting user interaction...');

      const assertion = await startAuthentication(options);

      const assertionToJSON = (assertn) => {
        const toB64 = (buf) => {
          if (!buf && buf !== 0) return '';
          if (typeof buf === 'string') return buf;
          try {
            const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
            let binary = '';
            for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
            const b64 = btoa(binary);
            return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          } catch (err) {
            console.error('Failed to convert buffer to base64url', err, buf);
            return '';
          }
        };

        const rawIdVal = assertn.rawId || assertn.id || '';

        return {
          id: assertn.id || '',
          rawId: toB64(rawIdVal),
          type: assertn.type || 'public-key',
          response: {
            clientDataJSON: assertn.response ? toB64(assertn.response.clientDataJSON) : '',
            authenticatorData: assertn.response ? toB64(assertn.response.authenticatorData) : '',
            signature: assertn.response ? toB64(assertn.response.signature) : '',
            userHandle: assertn.response && assertn.response.userHandle ? toB64(assertn.response.userHandle) : null,
          },
          clientExtensionResults: (assertn.getClientExtensionResults && assertn.getClientExtensionResults()) || assertn.clientExtensionResults || {},
        };
      };
      setMessage('Authentication ceremony complete, finishing login...');

      const verificationResp = await fetch('http://localhost:3002/login_finish', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          credential: assertionToJSON(assertion),
          username: username,
        }),
      });

      if (verificationResp.ok) {
        setMessage('Login successful!');
      } else {
        const errorText = await verificationResp.text();
        setMessage(`Login failed: ${errorText}`);
      }
    } catch (e) {
      setMessage(`An error occurred: ${e.message}`);
    }
  };

  return (
    <div className="App">
      <header className="App-header">
        <h1>Passkey Demo</h1>
        <div style={{ margin: '20px' }}>
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="Enter username"
            style={{ padding: '10px', marginRight: '10px' }}
          />
          <button onClick={handleRegister} style={{ padding: '10px', marginRight: '10px' }}>
            Register
          </button>
          <button onClick={handleLogin} style={{ padding: '10px' }}>
            Login
          </button>
        </div>
        {message && <div style={{ marginTop: '20px', color: 'lightgreen' }}>{message}</div>}
      </header>
    </div>
  );
}

export default App;
