async function checkUrl() {
  const button = document.getElementById('check-button');
  let timeoutId;
  try {
    const statusIcon = document.getElementById('status-icon');
    const statusText = document.getElementById('status-text');
    const confidenceSection = document.getElementById('confidence-section');
    const confidenceBar = document.getElementById('confidence-bar');
    const confidenceText = document.getElementById('confidence-text');
    const warningText = document.getElementById('warning-text');
    const feedbackSection = document.getElementById('feedback-section');

    // Reset UI
    button.disabled = true;
    statusIcon.className = 'status-icon';
    statusText.textContent = 'Checking...';
    confidenceSection.classList.add('hidden');
    warningText.classList.add('hidden');
    feedbackSection.classList.add('hidden');

    // Get current tab URL
    const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
    const url = tab.url;
    let displayUrl = url;
    if (displayUrl.length > 50) {
      displayUrl = displayUrl.slice(0, 47) + '...';
    }
    document.getElementById('site').textContent = displayUrl;

    // Add timeout for backend response
    const timeoutPromise = new Promise((_, reject) => {
      timeoutId = setTimeout(() => {
        reject(new Error('Request timed out. Backend may be offline or slow.'));
      }, 8000); // 8 seconds
    });

    // Send request to background script instead of backend directly
    const result = await Promise.race([
      new Promise((resolve, reject) => {
        chrome.runtime.sendMessage({ type: 'CHECK_URL_SAFETY', url }, response => {
          if (chrome.runtime.lastError) {
            reject(chrome.runtime.lastError);
          } else {
            resolve(response);
          }
        });
      }),
      timeoutPromise
    ]);
    clearTimeout(timeoutId);
    
    // Update UI based on result
    confidenceSection.classList.remove('hidden');
    feedbackSection.classList.remove('hidden');
    
    // Handle different status types
    if (result.error) {
      statusIcon.className = 'status-icon error';
      statusText.textContent = 'Error checking site';
      warningText.textContent = result.error || 'An error occurred while checking the site';
      warningText.classList.remove('hidden');
      confidenceSection.classList.add('hidden');
    } else {
      // The new API returns 'label': 'safe' or 'phishing', or status: 'SAFE'/'PHISHING'
      const confidence = result.confidence !== undefined ? Math.round(result.confidence * 100) : 100;
      confidenceBar.style.width = `${confidence}%`;
      confidenceText.textContent = `${confidence}%`;
      
      if (result.status === 'SAFE' || result.label === 'safe') {
        statusIcon.className = 'status-icon safe';
        statusText.textContent = 'Safe you can visit';
        warningText.classList.add('hidden');
      } else if (result.status === 'PHISHING' || result.label === 'phishing') {
        statusIcon.className = 'status-icon danger';
        statusText.textContent = 'Phishing Detected';
        warningText.classList.remove('hidden');
        warningText.textContent = result.message || 'This site has been identified as phishing.';
      } else {
        statusIcon.className = 'status-icon warning';
        statusText.textContent = 'Uncertain';
        warningText.classList.remove('hidden');
        warningText.textContent = 'Unable to determine site safety.';
      }
    }
  } catch (error) {
    console.error('Error:', error);
    const statusIcon = document.getElementById('status-icon');
    const statusText = document.getElementById('status-text');
    const warningText = document.getElementById('warning-text');
    const confidenceSection = document.getElementById('confidence-section');
    if (statusIcon) statusIcon.className = 'status-icon error';
    if (statusText) statusText.textContent = 'Error';
    if (warningText) {
    warningText.textContent = 'Failed to check website safety. Please try again.';
    warningText.classList.remove('hidden');
    }
    if (confidenceSection) confidenceSection.classList.add('hidden');
  } finally {
    if (button) button.disabled = false;
  }
}

// Initialize popup
document.addEventListener('DOMContentLoaded', () => {
  // Set up click handler
  document.getElementById('check-button').addEventListener('click', checkUrl);
  
  // Set up feedback handlers
  document.querySelectorAll('.feedback-button').forEach(button => {
    button.addEventListener('click', () => {
      const feedbackSection = document.getElementById('feedback-section');
      feedbackSection.innerHTML = '<p>Thank you for your feedback!</p>';
      setTimeout(() => {
        feedbackSection.classList.add('hidden');
      }, 2000);
    });
  });

  // Show initial URL
  chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
    let url = tabs[0].url;
    if (url.length > 50) {
      url = url.slice(0, 47) + '...';
    }
    document.getElementById('site').textContent = url;
  });
});
