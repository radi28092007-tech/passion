const mode = document.body.dataset.mode;
const csrfMeta = document.querySelector("meta[name='csrf-token']");
let csrfToken = csrfMeta.content;

async function postJson(path, payload) {
  const response = await fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrfToken,
    },
    body: JSON.stringify(payload),
  });
  let data = {};
  try {
    data = await response.json();
  } catch (error) {
    throw new Error(`Unexpected server response (${response.status}).`);
  }
  if (!response.ok) {
    throw new Error(data.error ?? `Request failed (${response.status}).`);
  }
  if (data.csrf_token) {
    csrfToken = data.csrf_token;
    csrfMeta.content = csrfToken;
  }
  return data;
}

function formValues(form) {
  return Object.fromEntries(new FormData(form).entries());
}

function showStatus(form, message, isError = false) {
  const status = form.querySelector(".form-status");
  status.textContent = message;
  status.classList.toggle("error-status", isError);
  status.classList.toggle("success-status", !isError);
}

function encodeBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0)).buffer;
}

function decodePublicKeyOptions(options) {
  const decoded = { ...options, challenge: decodeBase64Url(options.challenge) };
  if (options.user) {
    decoded.user = { ...options.user, id: decodeBase64Url(options.user.id) };
  }
  for (const key of ["allowCredentials", "excludeCredentials"]) {
    if (options[key]) {
      decoded[key] = options[key].map((credential) => ({
        ...credential,
        id: decodeBase64Url(credential.id),
      }));
    }
  }
  return decoded;
}

function serializeCredential(credential) {
  const response = credential.response;
  const result = {
    id: credential.id,
    rawId: encodeBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: encodeBase64Url(response.clientDataJSON),
    },
  };

  if ("attestationObject" in response) {
    result.response.attestationObject = encodeBase64Url(response.attestationObject);
    result.response.transports = response.getTransports?.() ?? [];
  } else {
    result.response.authenticatorData = encodeBase64Url(response.authenticatorData);
    result.response.signature = encodeBase64Url(response.signature);
    result.response.userHandle = response.userHandle
      ? encodeBase64Url(response.userHandle)
      : null;
  }
  return result;
}

function ensureWindowsHelloAvailable() {
  if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential) {
    throw new Error(
      "Windows Hello requires a supported browser and localhost or an HTTPS page.",
    );
  }
}

async function createPasskey(options) {
  ensureWindowsHelloAvailable();
  const credential = await navigator.credentials.create({
    publicKey: decodePublicKeyOptions(options),
  });
  if (!credential) {
    throw new Error("Windows Hello did not complete registration.");
  }
  return serializeCredential(credential);
}

async function getPasskey(options) {
  ensureWindowsHelloAvailable();
  const credential = await navigator.credentials.get({
    publicKey: decodePublicKeyOptions(options),
  });
  if (!credential) {
    throw new Error("Windows Hello did not complete verification.");
  }
  return serializeCredential(credential);
}

function handleFailure(form, error) {
  showStatus(form, error.message || "The request could not be completed.", true);
}

document.querySelector("#signup-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = formValues(form);
  try {
    if (mode === "vulnerable") {
      const result = await postJson("/api/auth/password/signup", values);
      showStatus(form, `${result.message} Recovery code: ${result.recovery_code}`);
      return;
    }
    const options = await postJson("/api/auth/webauthn/signup/options", {
      username: values.username,
    });
    const credential = await createPasskey(options);
    const result = await postJson("/api/auth/webauthn/signup/finish", credential);
    showStatus(form, `${result.message} Recovery code: ${result.recovery_code}`);
  } catch (error) {
    handleFailure(form, error);
  }
});

document.querySelector("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = formValues(form);
  try {
    if (mode === "vulnerable") {
      await postJson("/api/auth/password/login", values);
    } else {
      const options = await postJson("/api/auth/webauthn/login/options", {
        username: values.username,
      });
      const credential = await getPasskey(options);
      await postJson("/api/auth/webauthn/login/finish", credential);
    }
    window.location.assign("/");
  } catch (error) {
    handleFailure(form, error);
  }
});

document.querySelector("#recovery-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = formValues(form);
  try {
    if (mode === "vulnerable") {
      const result = await postJson("/api/auth/password/recover", values);
      showStatus(form, `${result.message} Recovery code: ${result.recovery_code}`);
      return;
    }
    const options = await postJson("/api/auth/webauthn/recovery/options", {
      username: values.username,
      recovery_code: values.recovery_code,
    });
    const credential = await createPasskey(options);
    const result = await postJson("/api/auth/webauthn/recovery/finish", credential);
    showStatus(form, `${result.message} Recovery code: ${result.recovery_code}`);
  } catch (error) {
    handleFailure(form, error);
  }
});

document.querySelector("#delete-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = formValues(form);
  try {
    if (mode === "vulnerable") {
      const result = await postJson("/api/auth/password/delete", values);
      showStatus(form, result.message);
    } else {
      const options = await postJson("/api/auth/webauthn/delete/options", {
        username: values.username,
        confirm_delete: values.confirm_delete,
      });
      const credential = await getPasskey(options);
      const result = await postJson("/api/auth/webauthn/delete/finish", credential);
      showStatus(form, result.message);
    }
    window.setTimeout(() => window.location.assign("/auth"), 1200);
  } catch (error) {
    handleFailure(form, error);
  }
});
