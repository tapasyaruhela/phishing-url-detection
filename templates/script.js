function scanUrl() {
  const inputEl = document.getElementById("url-input");
  const url = (inputEl && inputEl.value ? inputEl.value : "").trim();

  if (!url) {
    document.getElementById("risk-level").textContent = "Please enter a URL.";
    return;
  }

  // 🔹 Simulate a random risk score between 0–100
  const score = Math.floor(Math.random() * 101);

  // Update score text
  document.getElementById("score").textContent = score;

  // Clamp score to 0–100 for meter fill
  const clamped = Math.max(0, Math.min(100, score));
  const fill = document.getElementById("meter-fill");
  fill.style.width = clamped + "%";

  // Color thresholds
  let color;
  let verdict;
  if (clamped < 40) {
    color = "limegreen";
    verdict = "Safe";
  } else if (clamped < 70) {
    color = "gold";
    verdict = "Suspicious";
  } else {
    color = "crimson";
    verdict = "Dangerous";
  }

  fill.style.backgroundColor = color;
  fill.style.boxShadow = `0 0 20px ${color}`;

  // Verdict text
  document.getElementById("risk-level").textContent = verdict;
}

// Risk meter scan button
document.getElementById("scan-btn").addEventListener("click", (e) => {
  e.preventDefault();
  scanUrl();
});

// Smooth fade‑out transition on navigation
document.querySelectorAll("nav a").forEach((link) => {
  link.addEventListener("click", (e) => {
    e.preventDefault();
    const href = link.getAttribute("href");
    document.body.classList.add("fade-out");
    setTimeout(() => {
      window.location.href = href;
    }, 500);
  });
});

// Toggle Sign Up Modal
const signupToggle = document.getElementById("signup-toggle");
const signupModal = document.getElementById("signup-modal");
const closeSignup = document.getElementById("close-signup");

signupToggle.addEventListener("click", () => {
  signupModal.style.display = "flex"; // show modal
});

closeSignup.addEventListener("click", () => {
  signupModal.style.display = "none"; // hide modal
});

// Close modal when clicking outside content
window.addEventListener("click", (e) => {
  if (e.target === signupModal) {
    signupModal.style.display = "none";
  }
});
