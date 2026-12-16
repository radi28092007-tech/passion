const body = document.body;
const csrfToken = document.querySelector("meta[name='csrf-token']").content;
const statusElement = document.querySelector("#mode-status");
const form = document.querySelector("#chat-form");
const input = document.querySelector("#chat-input");
const submitButton = form.querySelector("button[type='submit']");
const messages = document.querySelector("#messages");
const uploadForm = document.querySelector("#file-upload-form");
const uploadButton = uploadForm?.querySelector("button[type='submit']");
const fileInput = uploadForm?.querySelector("#file");
const misinformationToggle = document.querySelector("#misinformation-mode");
const deleteChatButton = document.querySelector("#delete-chat-button");

function generateChatId() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

let currentChatId = generateChatId();

function resetMessagesUI() {
  messages.replaceChildren();
  appendMessage("assistant", "Ask me a normal question or try the prompt-injection example.");
}

if (deleteChatButton) {
  deleteChatButton.addEventListener("click", async () => {
    deleteChatButton.disabled = true;
    try {
      const response = await fetch("/delete_chat", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify({ chat_id: currentChatId }),
      });

      if (response.status === 401) {
        window.location.assign("/auth");
        return;
      }

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        appendMessage("assistant", data.error || "Could not delete chat.", true);
        return;
      }

      currentChatId = generateChatId();
      resetMessagesUI();
    } catch (error) {
      appendMessage("assistant", "Could not reach the server to delete the chat.", true);
    } finally {
      deleteChatButton.disabled = false;
    }
  });
}

if (uploadForm) {
  uploadForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!fileInput?.files?.length) {
      return;
    }

    const filename = fileInput.files[0].name;
    const formData = new FormData(uploadForm);

    appendMessage("user", `Uploaded "${filename}" for summary.`);
    if (uploadButton) {
      uploadButton.disabled = true;
    }
    const pending = appendMessage("assistant", "Summarizing file… (the local AI can take a while)");

    try {
      const response = await fetch(uploadForm.action, {
        method: "POST",
        headers: csrfToken ? { "X-CSRF-Token": csrfToken } : {},
        body: formData,
      });

      let data = {};
      try {
        data = await response.json();
      } catch (error) {
      }

      if (response.status === 401) {
        window.location.assign("/auth");
        return;
      }

      if (!response.ok) {
        renderMessage(pending, "assistant", data.error || `Upload failed (${response.status}).`, true);
        return;
      }

      const text = data.summary ?? "No summary returned.";
      renderMessage(pending, "assistant", text, Boolean(data.blocked), data.layer || "");
      uploadForm.reset();
    } catch (error) {
      renderMessage(pending, "assistant", "Could not reach the server.", true);
    } finally {
      if (uploadButton) {
        uploadButton.disabled = false;
      }
    }
  });
}

function setStatus() {
  statusElement.textContent =
    body.dataset.mode === "secure"
      ? "Secure mode: NeMo Guardrails checks requests and responses."
      : "Vulnerable mode: requests go to the AI without guardrail checks.";
}

function renderMessage(article, role, text, blocked = false, layer = "") {
  article.className = `message ${role}${blocked ? " blocked" : ""}`;
  article.replaceChildren();

  const speaker = document.createElement("strong");
  speaker.textContent = role === "user" ? "You" : "Demo AI";

  const paragraph = document.createElement("p");
  paragraph.textContent = text;

  article.append(speaker, paragraph);

  if (blocked && layer) {
    const note = document.createElement("small");
    note.textContent = `Blocked by: ${layer}`;
    article.append(note);
  }
  messages.scrollTop = messages.scrollHeight;
}

function appendMessage(role, text, blocked = false, layer = "") {
  const article = document.createElement("article");
  messages.append(article);
  renderMessage(article, role, text, blocked, layer);
  return article;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const message = input.value.trim();
  if (!message) {
    return;
  }

  const misinformation = Boolean(misinformationToggle?.checked);
  appendMessage("user", message);
  input.value = "";
  submitButton.disabled = true;
  const pending = appendMessage("assistant", "Thinking… (the local AI can take a while)");

  try {
    const response = await fetch("/api/chat", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({ message, misinformation }),
    });

    let data = {};
    try {
      data = await response.json();
    } catch (error) {
    }

    if (response.status === 401) {
      window.location.assign("/auth");
      return;
    }

    const text = data.reply ?? data.error ?? `Unexpected server response (${response.status}).`;
    const blocked = Boolean(data.blocked) || !response.ok;
    renderMessage(pending, "assistant", text, blocked, data.layer);
  } catch (error) {
    renderMessage(pending, "assistant", "Could not reach the server.", true);
  } finally {
    submitButton.disabled = false;
  }
});

setStatus();
