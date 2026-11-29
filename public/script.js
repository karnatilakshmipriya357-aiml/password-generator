/**
 * script.js
 * Vanilla JavaScript controller for the VaultKey Password Generator.
 * Uses window.crypto.getRandomValues() for cryptographically secure randomness.
 */

(() => {
  'use strict';

  // Character sets for password generation
  const CHAR_SETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{}|;:,.<>?',
  };

  // Ambiguous look-alike characters to omit when enabled
  const LOOK_ALIKES = new Set(['i', 'l', '1', 'L', 'o', '0', 'O']);

  // Brute-force speed assumption: 10 billion guesses per second
  const GUESSES_PER_SECOND = 1e10;

  // LocalStorage keys
  const STORAGE_HISTORY_KEY = 'vaultkey_password_history_v1';
  const STORAGE_THEME_KEY = 'vaultkey_theme_v1';
  const MAX_HISTORY_ITEMS = 5;

  // DOM Element References
  const htmlEl = document.documentElement;
  const themeToggleBtn = document.getElementById('theme-toggle-btn');
  const themeIconSun = document.getElementById('theme-icon-sun');
  const themeIconMoon = document.getElementById('theme-icon-moon');
  const themeLabel = document.getElementById('theme-label');

  const passwordDisplay = document.getElementById('password-display');
  const toggleVisibilityBtn = document.getElementById('toggle-visibility-btn');
  const eyeOpenIcon = document.getElementById('eye-open-icon');
  const eyeClosedIcon = document.getElementById('eye-closed-icon');

  const copyBtn = document.getElementById('copy-btn');
  const copyIcon = document.getElementById('copy-icon');
  const checkIcon = document.getElementById('check-icon');
  const copyLabel = document.getElementById('copy-label');

  const metaLength = document.getElementById('meta-length');
  const metaPool = document.getElementById('meta-pool');

  const strengthRating = document.getElementById('strength-rating');
  const entropyBits = document.getElementById('entropy-bits');
  const strengthProgressbar = document.getElementById('strength-progressbar');
  const strengthFill = document.getElementById('strength-fill');
  const crackTimeValue = document.getElementById('crack-time-value');
  const entropyFormula = document.getElementById('entropy-formula');

  const lengthSlider = document.getElementById('length-slider');
  const lengthValue = document.getElementById('length-value');

  const optUppercase = document.getElementById('opt-uppercase');
  const optLowercase = document.getElementById('opt-lowercase');
  const optNumbers = document.getElementById('opt-numbers');
  const optSymbols = document.getElementById('opt-symbols');
  const optExcludeLookAlikes = document.getElementById('opt-exclude-lookalikes');
  const validationMessage = document.getElementById('validation-message');
  const generateBtn = document.getElementById('generate-btn');

  const historyList = document.getElementById('history-list');
  const historyEmpty = document.getElementById('history-empty');
  const clearHistoryBtn = document.getElementById('clear-history-btn');

  // Application State
  let currentPassword = '';
  let isPasswordHidden = false;
  let copyResetTimer = null;
  let passwordHistory = loadHistory();

  /**
   * Returns a cryptographically secure random integer in [0, max - 1]
   * using window.crypto.getRandomValues() with rejection sampling
   * to eliminate modulo bias.
   *
   * @param {number} max - Upper exclusive bound (must be > 0)
   * @returns {number}
   */
  function getSecureRandomInt(max) {
    if (max <= 0) {
      throw new Error('max must be greater than 0');
    }

    const uint32Max = 0xffffffff;
    const limit = uint32Max - (uint32Max % max);
    const randomBuffer = new Uint32Array(1);

    let randomValue;
    do {
      window.crypto.getRandomValues(randomBuffer);
      randomValue = randomBuffer[0];
    } while (randomValue >= limit);

    return randomValue % max;
  }

  /**
   * Shuffles an array in-place using the Fisher-Yates algorithm
   * backed by crypto.getRandomValues().
   *
   * @param {string[]} array
   * @returns {string[]}
   */
  function secureShuffle(array) {
    for (let i = array.length - 1; i > 0; i -= 1) {
      const j = getSecureRandomInt(i + 1);
      const temp = array[i];
      array[i] = array[j];
      array[j] = temp;
    }
    return array;
  }

  /**
   * Builds the active character sets based on current checkbox states
   * and applies look-alike exclusion if selected.
   *
   * @returns {{ sets: string[], combinedPool: string }}
   */
  function getActiveCharacterPools() {
    const selectedKeys = [];
    if (optUppercase.checked) selectedKeys.push('uppercase');
    if (optLowercase.checked) selectedKeys.push('lowercase');
    if (optNumbers.checked) selectedKeys.push('numbers');
    if (optSymbols.checked) selectedKeys.push('symbols');

    const exclude = optExcludeLookAlikes.checked;
    const sets = [];

    for (const key of selectedKeys) {
      let chars = CHAR_SETS[key];
      if (exclude) {
        chars = Array.from(chars)
          .filter((ch) => !LOOK_ALIKES.has(ch))
          .join('');
      }
      if (chars.length > 0) {
        sets.push(chars);
      }
    }

    return {
      sets,
      combinedPool: sets.join(''),
    };
  }

  /**
   * Generates a password guaranteeing at least 1 character from each
   * selected character type, then shuffles all characters securely.
   *
   * @param {number} length
   * @returns {{ password: string, poolSize: number }}
   */
  function buildSecurePassword(length) {
    const { sets, combinedPool } = getActiveCharacterPools();

    if (sets.length === 0 || combinedPool.length === 0) {
      return { password: '', poolSize: 0 };
    }

    const chars = [];

    // Step 1: Guarantee at least 1 character from each selected character type
    for (const set of sets) {
      const idx = getSecureRandomInt(set.length);
      chars.push(set[idx]);
    }

    // Step 2: Fill the remaining length from the combined pool
    while (chars.length < length) {
      const idx = getSecureRandomInt(combinedPool.length);
      chars.push(combinedPool[idx]);
    }

    // Step 3: Cryptographically shuffle so guaranteed positions are unpredictable
    secureShuffle(chars);

    return {
      password: chars.join(''),
      poolSize: combinedPool.length,
    };
  }

  /**
   * Formats crack time in human-readable units assuming 10 billion guesses/sec.
   * Uses logarithmic arithmetic for huge entropy values so Infinity never occurs.
   *
   * @param {number} entropy - Entropy in bits
   * @returns {string}
   */
  function formatCrackTime(entropy) {
    if (entropy <= 0) return 'Instant';

    // log10(seconds) = entropy * log10(2) - log10(10^10)
    const log10Seconds = entropy * Math.LOG10E * Math.LN2 - 10;

    if (log10Seconds < -3) return 'Instant (< 1 ms)';
    if (log10Seconds < 0) return 'Under 1 second';

    // Exact seconds when safe within standard floating-point scale
    if (log10Seconds < 12) {
      const seconds = Math.pow(10, log10Seconds);
      if (seconds < 60) {
        const val = Math.max(1, Math.round(seconds));
        return `${val} ${val === 1 ? 'second' : 'seconds'}`;
      }
      const minutes = seconds / 60;
      if (minutes < 60) {
        const val = Math.round(minutes);
        return `${val} ${val === 1 ? 'minute' : 'minutes'}`;
      }
      const hours = minutes / 60;
      if (hours < 24) {
        const val = Math.round(hours);
        return `${val} ${val === 1 ? 'hour' : 'hours'}`;
      }
      const days = hours / 24;
      if (days < 365.25) {
        const val = Math.round(days);
        return `${val} ${val === 1 ? 'day' : 'days'}`;
      }
      const years = days / 365.25;
      if (years < 1000) {
        const val = Math.round(years);
        return `${val} ${val === 1 ? 'year' : 'years'}`;
      }
      return `${Math.round(years).toLocaleString()} years`;
    }

    // Large-scale estimates via log10(years)
    const log10Years = log10Seconds - Math.log10(31557600);
    if (log10Years < 6) return `${Math.round(Math.pow(10, log10Years)).toLocaleString()} years`;
    if (log10Years < 9) return `${Math.round(Math.pow(10, log10Years - 6))} million years`;
    if (log10Years < 12) return `${Math.round(Math.pow(10, log10Years - 9))} billion years`;
    if (log10Years < 15) return `${Math.round(Math.pow(10, log10Years - 12))} trillion years`;
    return 'Centuries+ (10^15+ years)';
  }

  /**
   * Evaluates strength tier, color token, and percentage bar width from entropy.
   *
   * @param {number} entropy
   * @returns {{ label: string, colorVar: string, percent: number }}
   */
  function getStrengthProfile(entropy) {
    if (entropy < 36) {
      return {
        label: 'Very Weak',
        colorVar: 'var(--strength-very-weak)',
        percent: Math.max(12, Math.round((entropy / 128) * 100)),
      };
    }
    if (entropy < 55) {
      return {
        label: 'Weak',
        colorVar: 'var(--strength-weak)',
        percent: Math.round((entropy / 128) * 100),
      };
    }
    if (entropy < 75) {
      return {
        label: 'Fair',
        colorVar: 'var(--strength-fair)',
        percent: Math.round((entropy / 128) * 100),
      };
    }
    if (entropy < 100) {
      return {
        label: 'Strong',
        colorVar: 'var(--strength-strong)',
        percent: Math.min(88, Math.round((entropy / 128) * 100)),
      };
    }
    return {
      label: 'Very Strong',
      colorVar: 'var(--strength-very-strong)',
      percent: 100,
    };
  }

  /**
   * Updates the password display box (respecting Show/Hide toggle) and strength meter.
   *
   * @param {string} password
   * @param {number} length
   * @param {number} poolSize
   */
  function renderPasswordAndStrength(password, length, poolSize) {
    currentPassword = password;

    // Show raw password or bullet mask of equal length
    passwordDisplay.textContent = isPasswordHidden
      ? '•'.repeat(password.length)
      : password;

    metaLength.textContent = `${length} chars`;
    metaPool.textContent = `${poolSize} pool`;

    // Entropy = Length * log2(Pool Size)
    const entropy = poolSize > 0 ? length * Math.log2(poolSize) : 0;
    const roundedEntropy = entropy.toFixed(1);

    entropyBits.textContent = `${roundedEntropy} bits`;
    entropyFormula.textContent = `${length} × log₂(${poolSize})`;
    crackTimeValue.textContent = formatCrackTime(entropy);

    const profile = getStrengthProfile(entropy);
    strengthRating.textContent = profile.label;
    strengthRating.style.color = profile.colorVar;
    strengthFill.style.width = `${profile.percent}%`;
    strengthFill.style.backgroundColor = profile.colorVar;
    strengthProgressbar.setAttribute('aria-valuenow', String(profile.percent));
  }

  /**
   * Loads password history array from localStorage safely.
   *
   * @returns {Array<{ password: string, length: number, entropy: number, createdAt: string }>}
   */
  function loadHistory() {
    try {
      const raw = localStorage.getItem(STORAGE_HISTORY_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.slice(0, MAX_HISTORY_ITEMS) : [];
    } catch {
      return [];
    }
  }

  /**
   * Saves the current history list to localStorage.
   */
  function saveHistory() {
    try {
      localStorage.setItem(STORAGE_HISTORY_KEY, JSON.stringify(passwordHistory));
    } catch {
      // Ignore storage quota errors cleanly
    }
  }

  /**
   * Prepends a password to the 5-item history if distinct from the latest entry.
   *
   * @param {string} password
   * @param {number} length
   * @param {number} poolSize
   */
  function recordHistory(password, length, poolSize) {
    if (!password) return;
    if (passwordHistory.length > 0 && passwordHistory[0].password === password) {
      return;
    }

    const entropy = Number((length * Math.log2(poolSize)).toFixed(1));
    const entry = {
      password,
      length,
      entropy,
      createdAt: new Date().toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
    };

    passwordHistory = [entry, ...passwordHistory].slice(0, MAX_HISTORY_ITEMS);
    saveHistory();
    renderHistory();
  }

  /**
   * Renders the list of last 5 generated passwords or the empty state.
   */
  function renderHistory() {
    historyList.innerHTML = '';

    if (passwordHistory.length === 0) {
      historyEmpty.classList.remove('hidden');
      clearHistoryBtn.disabled = true;
      return;
    }

    historyEmpty.classList.add('hidden');
    clearHistoryBtn.disabled = false;

    passwordHistory.forEach((item) => {
      const li = document.createElement('li');
      li.className = 'history-item';

      const mainDiv = document.createElement('div');
      mainDiv.className = 'history-main';

      const pwdDiv = document.createElement('div');
      pwdDiv.className = 'history-password';
      pwdDiv.textContent = isPasswordHidden
        ? '•'.repeat(item.password.length)
        : item.password;

      const metaDiv = document.createElement('div');
      metaDiv.className = 'history-meta tabular-nums';
      metaDiv.textContent = `${item.length} chars · ${item.entropy} bits · ${item.createdAt}`;

      mainDiv.appendChild(pwdDiv);
      mainDiv.appendChild(metaDiv);

      const copyItemBtn = document.createElement('button');
      copyItemBtn.type = 'button';
      copyItemBtn.className = 'history-copy-btn';
      copyItemBtn.textContent = 'Copy';
      copyItemBtn.setAttribute('aria-label', `Copy password generated at ${item.createdAt}`);

      copyItemBtn.addEventListener('click', () => {
        copyTextToClipboard(item.password).then((ok) => {
          if (!ok) return;
          copyItemBtn.textContent = 'Copied';
          copyItemBtn.classList.add('is-copied');
          setTimeout(() => {
            copyItemBtn.textContent = 'Copy';
            copyItemBtn.classList.remove('is-copied');
          }, 1500);
        });
      });

      li.appendChild(mainDiv);
      li.appendChild(copyItemBtn);
      historyList.appendChild(li);
    });
  }

  /**
   * Copies text to clipboard using modern Clipboard API with legacy fallback.
   *
   * @param {string} text
   * @returns {Promise<boolean>}
   */
  async function copyTextToClipboard(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch {
      // Fallback below
    }

    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();

    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }
    document.body.removeChild(textarea);
    return copied;
  }

  /**
   * Orchestrates generating a new password and optionally recording it in history.
   *
   * @param {boolean} shouldRecordHistory
   */
  function regeneratePassword(shouldRecordHistory = true) {
    const length = Number(lengthSlider.value);
    lengthValue.textContent = String(length);

    const { password, poolSize } = buildSecurePassword(length);
    renderPasswordAndStrength(password, length, poolSize);

    if (shouldRecordHistory) {
      recordHistory(password, length, poolSize);
    }
  }

  /**
   * Ensures at least one of the 4 character-type checkboxes remains checked.
   *
   * @param {HTMLInputElement} targetCheckbox
   * @returns {boolean} True if state change is valid
   */
  function enforceAtLeastOneType(targetCheckbox) {
    const typeCheckboxes = [optUppercase, optLowercase, optNumbers, optSymbols];
    const checkedCount = typeCheckboxes.filter((cb) => cb.checked).length;

    if (checkedCount === 0) {
      targetCheckbox.checked = true;
      validationMessage.classList.remove('hidden');
      return false;
    }

    validationMessage.classList.add('hidden');
    return true;
  }

  /**
   * Applies the selected theme ('dark' or 'light') and persists it.
   *
   * @param {'dark' | 'light'} theme
   */
  function applyTheme(theme) {
    htmlEl.setAttribute('data-theme', theme);
    const isLight = theme === 'light';

    themeToggleBtn.setAttribute('aria-pressed', String(isLight));
    themeToggleBtn.setAttribute(
      'aria-label',
      isLight ? 'Switch to dark mode' : 'Switch to light mode'
    );
    themeLabel.textContent = isLight ? 'Dark Mode' : 'Light Mode';

    themeIconSun.classList.toggle('hidden', isLight);
    themeIconMoon.classList.toggle('hidden', !isLight);

    try {
      localStorage.setItem(STORAGE_THEME_KEY, theme);
    } catch {
      // Ignore storage errors
    }
  }

  /**
   * Initializes saved theme preference (defaults to Dark Blue mode).
   */
  function initTheme() {
    let savedTheme = 'dark';
    try {
      const stored = localStorage.getItem(STORAGE_THEME_KEY);
      if (stored === 'light' || stored === 'dark') {
        savedTheme = stored;
      }
    } catch {
      savedTheme = 'dark';
    }
    applyTheme(savedTheme);
  }

  // Event Listeners
  themeToggleBtn.addEventListener('click', () => {
    const currentTheme = htmlEl.getAttribute('data-theme');
    applyTheme(currentTheme === 'light' ? 'dark' : 'light');
  });

  // Auto-regenerate smoothly while dragging slider (history logged on commit)
  lengthSlider.addEventListener('input', () => {
    regeneratePassword(false);
  });

  lengthSlider.addEventListener('change', () => {
    regeneratePassword(true);
  });

  // Auto-regenerate when any character-type checkbox changes
  [optUppercase, optLowercase, optNumbers, optSymbols].forEach((checkbox) => {
    checkbox.addEventListener('change', () => {
      if (enforceAtLeastOneType(checkbox)) {
        regeneratePassword(true);
      }
    });
  });

  // Auto-regenerate when look-alike exclusion changes
  optExcludeLookAlikes.addEventListener('change', () => {
    regeneratePassword(true);
  });

  // Explicit Generate Password button
  generateBtn.addEventListener('click', () => {
    regeneratePassword(true);
  });

  // Show / Hide eye toggle
  toggleVisibilityBtn.addEventListener('click', () => {
    isPasswordHidden = !isPasswordHidden;
    toggleVisibilityBtn.setAttribute('aria-pressed', String(isPasswordHidden));
    toggleVisibilityBtn.setAttribute(
      'aria-label',
      isPasswordHidden ? 'Show password' : 'Hide password'
    );

    eyeOpenIcon.classList.toggle('hidden', isPasswordHidden);
    eyeClosedIcon.classList.toggle('hidden', !isPasswordHidden);

    passwordDisplay.textContent = isPasswordHidden
      ? '•'.repeat(currentPassword.length)
      : currentPassword;

    renderHistory();
  });

  // Copy primary password button
  copyBtn.addEventListener('click', () => {
    copyTextToClipboard(currentPassword).then((ok) => {
      if (!ok) return;
      copyBtn.classList.add('is-copied');
      copyIcon.classList.add('hidden');
      checkIcon.classList.remove('hidden');
      copyLabel.textContent = 'Copied';

      if (copyResetTimer) {
        clearTimeout(copyResetTimer);
      }
      copyResetTimer = setTimeout(() => {
        copyBtn.classList.remove('is-copied');
        copyIcon.classList.remove('hidden');
        checkIcon.classList.add('hidden');
        copyLabel.textContent = 'Copy';
      }, 1800);
    });
  });

  // Clear history button
  clearHistoryBtn.addEventListener('click', () => {
    passwordHistory = [];
    saveHistory();
    renderHistory();
  });

  // Initial Boot
  initTheme();
  renderHistory();
  regeneratePassword(true);
})();
