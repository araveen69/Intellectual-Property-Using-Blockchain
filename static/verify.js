const hashInput = document.querySelector("#hash");
const status = document.querySelector("#status");
const result = document.querySelector("#result");

async function showVerification(data) {
  result.replaceChildren();
  if (!data.found) {
    status.textContent = "No registration found for this SHA-256.";
    status.className = "error";
    return;
  }
  status.textContent = "Registration found.";
  status.className = "verified";
  hashInput.value = data.sha256;
  const details = document.createElement("pre");
  details.textContent = JSON.stringify(data, null, 2);
  result.append(details);
  const certificate = document.createElement("a");
  certificate.href = `/assets/${encodeURIComponent(data.sha256)}/certificate`;
  certificate.textContent = "Download proof-of-registration certificate";
  result.append(certificate);
}

async function verifyHash(hash) {
  status.textContent = "Verifying…";
  status.className = "";
  const response = await fetch(`/verify/${encodeURIComponent(hash.trim())}`);
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.detail || "Verification failed.");
  }
  await showVerification(data);
}

document.querySelector("#hash-form").addEventListener("submit", async event => {
  event.preventDefault();
  try {
    await verifyHash(hashInput.value);
  } catch (error) {
    status.textContent = error.message;
    status.className = "error";
  }
});

document.querySelector("#file-form").addEventListener("submit", async event => {
  event.preventDefault();
  const file = document.querySelector("#file").files[0];
  if (!file) {
    status.textContent = "Choose a file first.";
    status.className = "error";
    return;
  }
  status.textContent = "Hashing and verifying…";
  status.className = "";
  const body = new FormData();
  body.append("file", file);
  try {
    const response = await fetch("/verify", { method: "POST", body });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Verification failed.");
    }
    await showVerification(data);
  } catch (error) {
    status.textContent = error.message;
    status.className = "error";
  }
});

if (hashInput.value) {
  verifyHash(hashInput.value).catch(error => {
    status.textContent = error.message;
    status.className = "error";
  });
}
