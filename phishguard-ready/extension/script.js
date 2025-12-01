// Sidebar and navigation event listeners
document.addEventListener('DOMContentLoaded', function() {
  document.getElementById('dashboard-link').addEventListener('click', function(e) {
    e.preventDefault();
    showSection('dashboard');
    toggleSidebar();
  });
  document.getElementById('settings-link').addEventListener('click', function(e) {
    e.preventDefault();
    showSection('settings');
    toggleSidebar();
  });
  document.getElementById('account-link').addEventListener('click', function(e) {
    e.preventDefault();
    showSection('account');
    toggleSidebar();
  });
  document.getElementById('scanner-link').addEventListener('click', function(e) {
    e.preventDefault();
    showSection('scanner');
  });
  document.getElementById('history-link').addEventListener('click', function(e) {
    e.preventDefault();
    showSection('history');
  });
  document.getElementById('menu-btn').addEventListener('click', function(e) {
    e.preventDefault();
    toggleSidebar();
  });
  document.getElementById('overlay').addEventListener('click', function(e) {
    e.preventDefault();
    toggleSidebar();
  });
});

// Scan history clear button event
document.addEventListener('DOMContentLoaded', function() {
  document.getElementById('clear-history').addEventListener('click', function(e) {
    e.preventDefault();
    clearHistory();
  });
});
function showResult(url, status) {
  const resultContainer = document.getElementById("result");
  resultContainer.innerHTML = `
    <div style="padding:10px; border-radius:8px; background:rgba(0,0,0,0.4);">
      <p><strong>URL:</strong> ${url}</p>
      <p><strong>Result:</strong> ${status.toUpperCase()}</p>
    </div>
  `;
}

// ===== SECTION SWITCHING =====
function showSection(sectionId) {
  document.querySelectorAll('.section').forEach(section => {
    section.classList.remove('active');
  });
  document.getElementById(sectionId).classList.add('active');

  document.querySelectorAll('.nav-links a').forEach(link => {
    link.classList.remove('active');
  });
  const navLink = document.querySelector(`.nav-links a[onclick*="${sectionId}"]`);
  if (navLink) navLink.classList.add('active');
  
  // Load metrics when dashboard is shown
  if (sectionId === 'dashboard') {
    loadMetrics();
  }
}

// ===== SIDEBAR TOGGLE =====
function toggleSidebar() {
  const sidebar = document.getElementById("sidebar");
  const overlay = document.getElementById("overlay");

  sidebar.classList.toggle("active");
  overlay.classList.toggle("active");
}

// ===== SCANNER =====
document.getElementById("scan-btn").addEventListener("click", scanUrl);

function scanUrl() {
  const urlInput = document.getElementById("url-input").value.trim();
  const resultContainer = document.getElementById("result");

  if (!urlInput) {
    resultContainer.innerHTML = `<p style="color: #ff6b6b;">⚠ Please enter a valid URL</p>`;
    return;
  }

  resultContainer.innerHTML = "Scanning...";

  // Use the same method as background script for consistency
  chrome.runtime.sendMessage({ action: "scan", url: urlInput }, (response) => {
    if (response && response.status) {
      const status = response.status;
      resultContainer.innerHTML = `
        <div style="padding: 20px; background: rgba(0,0,0,0.6); border-radius: 12px; margin-top: 15px;">
          <p><strong>Scanned URL:</strong> ${urlInput}</p>
          <p><strong>Result:</strong> ${status}</p>
        </div>
      `;
      loadHistory(); // Reload history from chrome storage
      loadMetrics(); // Load metrics separately
    } else {
      resultContainer.innerHTML = `<p style="color: #ff6b6b;">Error connecting to server.</p>`;
    }
  });
}

function loadMetrics() {
  console.log("Loading metrics...");
  chrome.runtime.sendMessage({ action: "getMetrics" }, (response) => {
    console.log("Metrics response received:", response);
    if (response && response.success && response.data) {
      console.log("Metrics data:", response.data);
      
      // Check if the data has the metrics nested or at root level
      const metricsData = response.data.metrics || response.data;
      updateDashboard(metricsData);
    } else {
      console.error("Error loading metrics:", response ? response.error : "No response");
      // Show an error message instead of default values
      document.querySelectorAll('.dashboard-grid .card p').forEach(element => {
        element.textContent = "Loading...";
      });
      document.querySelectorAll('.confusion-matrix td').forEach(element => {
        element.textContent = "-";
      });
    }
  });
}

function updateDashboard(data) {
  console.log("Updating dashboard with data:", data);
  
  try {
    // Update percentage-based metrics (multiply by 100 for percentage)
    if (document.getElementById("accuracy") && data.accuracy !== undefined) {
      document.getElementById("accuracy").textContent = `${(data.accuracy * 100).toFixed(2)}%`;
    }
    if (document.getElementById("precision_normal") && data.precision_normal !== undefined) {
      document.getElementById("precision_normal").textContent = `${(data.precision_normal * 100).toFixed(2)}%`;
    }
    if (document.getElementById("recall_normal") && data.recall_normal !== undefined) {
      document.getElementById("recall_normal").textContent = `${(data.recall_normal * 100).toFixed(2)}%`;
    }
    if (document.getElementById("f1_normal") && data.f1_normal !== undefined) {
      document.getElementById("f1_normal").textContent = `${(data.f1_normal * 100).toFixed(2)}%`;
    }
    if (document.getElementById("precision_phishing") && data.precision_phishing !== undefined) {
      document.getElementById("precision_phishing").textContent = `${(data.precision_phishing * 100).toFixed(2)}%`;
    }
    if (document.getElementById("recall_phishing") && data.recall_phishing !== undefined) {
      document.getElementById("recall_phishing").textContent = `${(data.recall_phishing * 100).toFixed(2)}%`;
    }

    // Update confusion matrix values (these should be integers)
    if (document.getElementById("cm_00") && data.cm_00 !== undefined) {
      document.getElementById("cm_00").textContent = data.cm_00;
    }
    if (document.getElementById("cm_01") && data.cm_01 !== undefined) {
      document.getElementById("cm_01").textContent = data.cm_01;
    }
    if (document.getElementById("cm_10") && data.cm_10 !== undefined) {
      document.getElementById("cm_10").textContent = data.cm_10;
    }
    if (document.getElementById("cm_11") && data.cm_11 !== undefined) {
      document.getElementById("cm_11").textContent = data.cm_11;
    }
    
    console.log("Dashboard updated successfully");
  } catch (error) {
    console.error("Error updating dashboard:", error);
    // Show error state
    document.querySelectorAll('.dashboard-grid .card p').forEach(element => {
      element.textContent = "Error";
    });
    document.querySelectorAll('.confusion-matrix td').forEach(element => {
      element.textContent = "Error";
    });
  }
}

function showNotification(url, status) {
  if (window.chrome && chrome.notifications) {
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'icon.png',
      title: 'PhishGuard Scan Result',
      message: `Site: ${url}\nResult: ${status}`
    });
  }
}

// ===== HISTORY =====
document.addEventListener('DOMContentLoaded', loadHistory);
document.getElementById('clear-history').addEventListener('click', clearHistory);

function loadHistory() {
    chrome.storage.local.get({ history: [] }, (items) => {
        const history = items.history;
        const historyTableBody = document.getElementById('history-table').querySelector('tbody');
        historyTableBody.innerHTML = ''; // Clear existing rows
        
        history.forEach(item => {
            const row = historyTableBody.insertRow();
            const urlCell = row.insertCell(0);
            const statusCell = row.insertCell(1);
            const dateCell = row.insertCell(2);
            const timeCell = row.insertCell(3);

            urlCell.textContent = item.url;
            statusCell.textContent = item.status;
            statusCell.className = item.status === 'safe' ? 'status-safe' : 'status-phishing';
            
            const timestamp = new Date(item.timestamp);
            dateCell.textContent = timestamp.toLocaleDateString();
            timeCell.textContent = timestamp.toLocaleTimeString();
        });

        // Calculate and update stats
        const totalScans = history.length;
        const threatsBlocked = history.filter(item => item.status === 'phishing').length;
        const safeSites = history.filter(item => item.status === 'safe').length;
        updateStats({
            total_scans: totalScans,
            threats_blocked: threatsBlocked,
            safe_sites: safeSites
        });
    });
}

function addHistory(url, status) {
    chrome.storage.local.get({ history: [] }, (items) => {
        const history = items.history;
        
        // Add new item to the beginning of the array
        history.unshift({ url, status, timestamp: new Date().toLocaleString() });

        // Limit history to a reasonable number, same as background script
        if (history.length > 500) {
            history.pop();
        }

        chrome.storage.local.set({ history: history }, () => {
            loadHistory(); // Reload the table to show the new entry
        });
    });
}

function clearHistory() {
    chrome.storage.local.set({ history: [] }, () => {
        loadHistory(); // Reload the table (which will be empty)
    });
}

// Search filter
document.getElementById("search-filter").addEventListener("input", function() {
  const filter = this.value.toLowerCase();
  const rows = document.querySelectorAll("#history-table tbody tr");
  rows.forEach(row => {
    const url = row.cells[0].textContent.toLowerCase();
    row.style.display = url.includes(filter) ? "" : "none";
  });
});

// Clear history
document.getElementById("clear-history").addEventListener("click", function() {
  localStorage.removeItem('scanHistory');
  loadHistory();
});

// ===== STATS PLACEHOLDERS =====
function updateStats(stats) {
  if (!stats) return;
  document.getElementById("total-scans").textContent = stats.total_scans || "0";
  document.getElementById("threats-blocked").textContent = stats.threats_blocked || "0";
  document.getElementById("safe-sites").textContent = stats.safe_sites || "0";
}

// ===== INITIALIZE PLACEHOLDERS =====
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("total-scans").textContent = "0";
  document.getElementById("threats-blocked").textContent = "0";
  document.getElementById("safe-sites").textContent = "0";
  
  // Load metrics on page load with a slight delay
  setTimeout(() => {
    loadMetrics();
  }, 1000);

  // Add event listeners for sidebar and nav buttons
  document.querySelectorAll('.sidebar a').forEach(link => {
    link.addEventListener('click', function(e) {
      e.preventDefault();
      const sectionId = this.getAttribute('onclick').match(/'([^']+)'/)[1];
      showSection(sectionId);
      toggleSidebar();
    });
  });

  document.querySelectorAll('.nav-links a').forEach(link => {
    link.addEventListener('click', function(e) {
      e.preventDefault();
      const sectionId = this.getAttribute('onclick').match(/'([^']+)'/)[1];
      showSection(sectionId);
    });
  });
});