(function () {
  var VAULT_KEY = "grokDashboardVault";
  var LEGACY_NOTES_KEY = "grokDashboardNotes";
  var ITERATIONS = 200000;
  var VERIFIER_TEXT = "grok-bot-dashboard-ok";
  var AUTOSAVE_MS = 400;

  var gate = document.getElementById("gate");
  var setupForm = document.getElementById("setup-form");
  var signinForm = document.getElementById("signin-form");
  var dashboard = document.getElementById("dashboard");
  var newPasscode = document.getElementById("new-passcode");
  var confirmPasscode = document.getElementById("confirm-passcode");
  var passcodeInput = document.getElementById("passcode");
  var setupMessage = document.getElementById("setup-message");
  var signinMessage = document.getElementById("signin-message");
  var setupSubmit = document.getElementById("setup-submit");
  var signinSubmit = document.getElementById("signin-submit");
  var resetButton = document.getElementById("reset-lock");
  var lockButton = document.getElementById("lock-dashboard");
  var notes = document.getElementById("notes");
  var saveButton = document.getElementById("save-notes");
  var clearButton = document.getElementById("clear-notes");
  var statusLine = document.getElementById("notes-status");

  var sessionKey = null;
  var timer = null;
  var epoch = 0;
  var saveChain = Promise.resolve();
  var busy = false;
  var encoder = new TextEncoder();
  var decoder = new TextDecoder();

  if (!gate || !setupForm || !signinForm || !dashboard || !newPasscode || !confirmPasscode || !passcodeInput || !setupMessage || !signinMessage || !setupSubmit || !signinSubmit || !resetButton || !lockButton || !notes || !saveButton || !clearButton || !statusLine) {
    return;
  }

  function formatTime(date) {
    var hours = String(date.getHours()).padStart(2, "0");
    var minutes = String(date.getMinutes()).padStart(2, "0");
    return hours + ":" + minutes;
  }

  function setStatus(message) {
    statusLine.textContent = message;
  }

  function storageGet(key) {
    try {
      return localStorage.getItem(key);
    } catch (err) {
      return null;
    }
  }

  function bytesToBase64(bytes) {
    var binary = "";
    var i;
    for (i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function base64ToBytes(value) {
    var binary = atob(value);
    var bytes = new Uint8Array(binary.length);
    var i;
    for (i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function readVault() {
    var raw = storageGet(VAULT_KEY);
    if (raw === null) {
      return null;
    }
    try {
      var vault = JSON.parse(raw);
      var iterations = vault && vault.iterations;
      var valid = vault
        && typeof vault.salt === "string"
        && vault.verifier
        && typeof vault.verifier.iv === "string"
        && typeof vault.verifier.ciphertext === "string"
        && vault.notes
        && typeof vault.notes.iv === "string"
        && typeof vault.notes.ciphertext === "string"
        && Number.isInteger(iterations)
        && iterations >= ITERATIONS;
      if (!valid) {
        return { corrupt: true };
      }
      return vault;
    } catch (err) {
      return { corrupt: true };
    }
  }

  function deriveKey(passcode, saltBytes, iterations) {
    return crypto.subtle.importKey(
      "raw",
      encoder.encode(passcode),
      "PBKDF2",
      false,
      ["deriveKey"]
    ).then(function (material) {
      return crypto.subtle.deriveKey(
        {
          name: "PBKDF2",
          salt: saltBytes,
          iterations: iterations,
          hash: "SHA-256"
        },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    });
  }

  function encryptString(key, text) {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    return crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv },
      key,
      encoder.encode(text)
    ).then(function (ciphertext) {
      return {
        iv: bytesToBase64(iv),
        ciphertext: bytesToBase64(new Uint8Array(ciphertext))
      };
    });
  }

  function decryptString(key, packed) {
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(packed.iv) },
      key,
      base64ToBytes(packed.ciphertext)
    ).then(function (plain) {
      return decoder.decode(plain);
    });
  }

  function showSetup() {
    sessionKey = null;
    notes.value = "";
    dashboard.hidden = true;
    signinForm.hidden = true;
    setupForm.hidden = false;
    gate.hidden = false;
    signinMessage.textContent = "";
  }

  function showSignIn() {
    notes.value = "";
    dashboard.hidden = true;
    setupForm.hidden = true;
    signinForm.hidden = false;
    gate.hidden = false;
    setupMessage.textContent = "";
  }

  function showDashboard() {
    gate.hidden = true;
    setupForm.hidden = true;
    signinForm.hidden = true;
    dashboard.hidden = false;
  }

  function setBusy(next) {
    busy = next;
    setupSubmit.disabled = next;
    signinSubmit.disabled = next;
    newPasscode.disabled = next;
    confirmPasscode.disabled = next;
    passcodeInput.disabled = next;
  }

  function yieldToPaint() {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, 20);
    });
  }

  function createVault(passcode) {
    var generation = epoch;
    var legacy = storageGet(LEGACY_NOTES_KEY);
    var initialNotes = typeof legacy === "string" ? legacy : "";
    var salt = crypto.getRandomValues(new Uint8Array(16));
    return deriveKey(passcode, salt, ITERATIONS).then(function (key) {
      if (generation !== epoch) {
        throw new Error("cancelled");
      }
      return encryptString(key, VERIFIER_TEXT).then(function (verifier) {
        return encryptString(key, initialNotes).then(function (notesPacked) {
          return { key: key, notes: initialNotes, verifier: verifier, notesPacked: notesPacked };
        });
      });
    }).then(function (created) {
      if (generation !== epoch) {
        throw new Error("cancelled");
      }
      var vault = {
        v: 1,
        iterations: ITERATIONS,
        salt: bytesToBase64(salt),
        verifier: created.verifier,
        notes: created.notesPacked
      };
      try {
        localStorage.setItem(VAULT_KEY, JSON.stringify(vault));
        localStorage.removeItem(LEGACY_NOTES_KEY);
      } catch (err) {
        try {
          localStorage.removeItem(VAULT_KEY);
        } catch (ignore) {}
        throw err;
      }
      return { key: created.key, notes: created.notes };
    });
  }

  function unlock(passcode) {
    var vault = readVault();
    if (!vault || vault.corrupt) {
      return Promise.reject(new Error("corrupt"));
    }
    return deriveKey(passcode, base64ToBytes(vault.salt), vault.iterations).then(function (key) {
      return decryptString(key, vault.verifier).then(function (verified) {
        if (verified !== VERIFIER_TEXT) {
          throw new Error("mismatch");
        }
        return decryptString(key, vault.notes).then(function (text) {
          return { key: key, notes: text };
        }).catch(function () {
          return { key: key, notes: "", unreadable: true };
        });
      });
    });
  }

  function doPersist() {
    var key = sessionKey;
    var value = notes.value;
    var generation = epoch;
    if (!key || generation !== epoch) {
      return Promise.resolve();
    }
    return encryptString(key, value).then(function (packed) {
      if (generation !== epoch) {
        return;
      }
      var vault = readVault();
      if (!vault || vault.corrupt) {
        throw new Error("missing");
      }
      vault.notes = packed;
      localStorage.setItem(VAULT_KEY, JSON.stringify(vault));
      if (sessionKey === key) {
        setStatus("Saved at " + formatTime(new Date()));
      }
    }).catch(function () {
      if (sessionKey === key && generation === epoch) {
        setStatus("Could not save notes in this browser.");
      }
    });
  }

  function enqueueSave() {
    var run = saveChain.then(doPersist, doPersist);
    saveChain = run.then(function () {}, function () {});
    return run;
  }

  function scheduleSave() {
    if (!sessionKey) {
      return;
    }
    if (timer) {
      window.clearTimeout(timer);
    }
    timer = window.setTimeout(function () {
      timer = null;
      enqueueSave();
    }, AUTOSAVE_MS);
  }

  function saveNow() {
    if (timer) {
      window.clearTimeout(timer);
      timer = null;
    }
    return enqueueSave();
  }

  setupForm.addEventListener("submit", function (event) {
    event.preventDefault();
    if (busy) {
      return;
    }
    var passcode = newPasscode.value;
    var confirmValue = confirmPasscode.value;
    if (passcode.length < 8) {
      setupMessage.textContent = "Passcode must be at least 8 characters.";
      return;
    }
    if (passcode !== confirmValue) {
      setupMessage.textContent = "Passcodes do not match.";
      return;
    }
    if (!window.crypto || !crypto.subtle) {
      setupMessage.textContent = "This browser cannot lock notes locally.";
      return;
    }
    setBusy(true);
    setupMessage.textContent = "Setting passcode…";
    yieldToPaint().then(function () {
      return createVault(passcode);
    }).then(function (opened) {
      newPasscode.value = "";
      confirmPasscode.value = "";
      sessionKey = opened.key;
      notes.value = opened.notes;
      setStatus("");
      showDashboard();
    }).catch(function () {
      sessionKey = null;
      setupMessage.textContent = "Could not set a passcode in this browser.";
    }).then(function () {
      setBusy(false);
    });
  });

  signinForm.addEventListener("submit", function (event) {
    event.preventDefault();
    if (busy) {
      return;
    }
    var passcode = passcodeInput.value;
    if (!passcode) {
      signinMessage.textContent = "Enter the passcode.";
      return;
    }
    var vault = readVault();
    if (!vault || vault.corrupt) {
      signinMessage.textContent = "The saved lock could not be read. Reset it to start over.";
      dashboard.hidden = true;
      notes.value = "";
      sessionKey = null;
      return;
    }
    setBusy(true);
    signinMessage.textContent = "Checking passcode…";
    yieldToPaint().then(function () {
      return unlock(passcode);
    }).then(function (opened) {
      passcodeInput.value = "";
      signinMessage.textContent = "";
      sessionKey = opened.key;
      notes.value = opened.notes;
      setStatus(opened.unreadable ? "Could not read saved notes in this browser." : "");
      showDashboard();
    }).catch(function (err) {
      sessionKey = null;
      notes.value = "";
      dashboard.hidden = true;
      if (err && err.message === "corrupt") {
        signinMessage.textContent = "The saved lock could not be read. Reset it to start over.";
      } else {
        signinMessage.textContent = "Wrong passcode.";
      }
    }).then(function () {
      setBusy(false);
    });
  });

  notes.addEventListener("input", scheduleSave);

  saveButton.addEventListener("click", function () {
    saveNow();
  });

  clearButton.addEventListener("click", function () {
    notes.value = "";
    saveNow();
  });

  lockButton.addEventListener("click", function () {
    var pending = saveNow();
    pending.then(function () {
      sessionKey = null;
      notes.value = "";
      setStatus("");
      passcodeInput.value = "";
      signinMessage.textContent = "";
      showSignIn();
    });
  });

  resetButton.addEventListener("click", function () {
    var confirmed = window.confirm("Reset the local lock and delete the saved notes on this browser? This cannot be undone.");
    if (!confirmed) {
      return;
    }
    epoch += 1;
    if (timer) {
      window.clearTimeout(timer);
      timer = null;
    }
    saveChain.then(function () {
      sessionKey = null;
      notes.value = "";
      setStatus("");
      try {
        localStorage.removeItem(VAULT_KEY);
        localStorage.removeItem(LEGACY_NOTES_KEY);
      } catch (err) {
        showSignIn();
        signinMessage.textContent = "Could not reset the lock in this browser.";
        return;
      }
      newPasscode.value = "";
      confirmPasscode.value = "";
      passcodeInput.value = "";
      showSetup();
      setupMessage.textContent = "Local lock reset. Set a new passcode.";
    });
  });

  var existing = readVault();
  if (!window.crypto || !crypto.subtle) {
    showSetup();
    setupMessage.textContent = "This browser cannot lock notes locally.";
  } else if (existing && existing.corrupt) {
    showSignIn();
    signinMessage.textContent = "The saved lock could not be read. Reset it to start over.";
  } else if (existing) {
    showSignIn();
  } else {
    showSetup();
  }
})();
