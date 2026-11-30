(function () {
  var STORAGE_KEY = "grokDashboardNotes";
  var AUTOSAVE_MS = 400;

  var notes = document.getElementById("notes");
  var saveButton = document.getElementById("save-notes");
  var clearButton = document.getElementById("clear-notes");
  var statusLine = document.getElementById("notes-status");
  var timer = null;

  if (!notes || !saveButton || !clearButton || !statusLine) {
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

  function persist() {
    try {
      localStorage.setItem(STORAGE_KEY, notes.value);
      setStatus("Saved at " + formatTime(new Date()));
    } catch (err) {
      setStatus("Could not save notes in this browser.");
    }
  }

  function scheduleSave() {
    if (timer) {
      window.clearTimeout(timer);
    }
    timer = window.setTimeout(function () {
      timer = null;
      persist();
    }, AUTOSAVE_MS);
  }

  function load() {
    try {
      var stored = localStorage.getItem(STORAGE_KEY);
      if (typeof stored === "string") {
        notes.value = stored;
      }
    } catch (err) {
      setStatus("Could not read saved notes in this browser.");
    }
  }

  notes.addEventListener("input", scheduleSave);

  saveButton.addEventListener("click", function () {
    if (timer) {
      window.clearTimeout(timer);
      timer = null;
    }
    persist();
  });

  clearButton.addEventListener("click", function () {
    if (timer) {
      window.clearTimeout(timer);
      timer = null;
    }
    notes.value = "";
    try {
      localStorage.removeItem(STORAGE_KEY);
      setStatus("Saved at " + formatTime(new Date()));
    } catch (err) {
      setStatus("Could not clear notes in this browser.");
    }
  });

  load();
})();
