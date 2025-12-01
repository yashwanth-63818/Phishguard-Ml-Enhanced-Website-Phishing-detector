const API_URL = "http://127.0.0.1:5000/predict"; // Flask API

function shortenUrl(url) {
  try {
    const urlObj = new URL(url);
    const domain = urlObj.hostname;
    const path = urlObj.pathname;
    
    // If path is just "/" or empty, show only domain
    if (!path || path === '/') {
      return domain;
    }
    
    // If path is long, truncate it
    if (path.length > 30) {
      return domain + path.substring(0, 27) + '...';
    }
    
    return domain + path;
  } catch (e) {
    // If URL parsing fails, truncate the original URL
    return url.length > 50 ? url.substring(0, 47) + '...' : url;
  }
}

function scanUrl(url, sendResponse) {
  fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url })
  })
    .then(res => res.json())
    .then(data => {
      const status = data.result || "error";

      // Save history
      chrome.storage.local.get({ history: [] }, (items) => {
        const history = items.history;
        history.unshift({
          url,
          status,
          timestamp: new Date().toLocaleString()
        });
        chrome.storage.local.set({ history: history.slice(0, 500) });
      });

      // Send notification with shortened URL
      const shortUrl = shortenUrl(url);
      
      if (status === "phishing") {
        chrome.notifications.create({
          type: "basic",
          iconUrl: "icon.png",
          title: "⚠️ Phishing Detected",
          message: `${shortUrl}\nStatus: PHISHING`,
          priority: 2
        });
      } else if (status === "safe") {
        chrome.notifications.create({
            type: 'basic',
            iconUrl: 'icon.png',
            title: '✅ Site Safe',
            message: `${shortUrl}\nStatus: SAFE`
        });
      } else {
        chrome.notifications.create({
            type: 'basic',
            iconUrl: 'icon.png',
            title: 'PhishGuard Scan',
            message: `${shortUrl}\nStatus: ${status.toUpperCase()}`
        });
      }

      if (sendResponse) {
        sendResponse({ url, status });
      }
    })
    .catch(err => {
      console.error("API error:", err);
      if (sendResponse) {
        sendResponse({ url, status: "error" });
      }
    });
}

chrome.runtime.onInstalled.addListener(() => {
  console.log("PhishGuard extension installed");
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "scan") {
    scanUrl(message.url, sendResponse);
    return true; // async response
  } else if (message.action === "getMetrics") {
    console.log("Background: Fetching metrics from API...");
    fetch("http://127.0.0.1:5000/metrics")
      .then(response => {
        console.log("Background: Metrics response status:", response.status);
        return response.json();
      })
      .then(data => {
        console.log("Background: Metrics data received:", data);
        if (data.error) {
          sendResponse({ success: false, error: data.error });
        } else {
          sendResponse({ success: true, data: data });
        }
      })
      .catch(error => {
        console.error("Background: Error fetching metrics:", error);
        sendResponse({ success: false, error: error.message });
      });
    return true; // async response
  }
});

chrome.tabs.onUpdated.addListener(function(tabId, changeInfo, tab) {
  if (changeInfo.status === 'complete' && tab.url && tab.url.startsWith('http')) {
    scanUrl(tab.url);
  }
});
