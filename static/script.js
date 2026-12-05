/**
 * =============================================================================
 * SecureSync – Multi Detection System
 * File: static/script.js
 * Description: Client-side engine orchestrating multi-modal threat analysis
 *              (Text, Image, Audio, Video), live statistics, PDF report dispatch,
 *              audit history filtering, and real-time forensic visualizations.
 * =============================================================================
 */

document.addEventListener('DOMContentLoaded', () => {
    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute('content') || '' : '';
    }

    // -------------------------------------------------------------------------
    // DOM Elements - Text Mode
    // -------------------------------------------------------------------------
    const messageInput = document.getElementById('message-input');
    const charCountEl = document.getElementById('char-count');
    const wordCountEl = document.getElementById('word-count');
    const btnScan = document.getElementById('btn-scan');
    const btnClear = document.getElementById('btn-clear');
    const btnPaste = document.getElementById('btn-paste');
    const presetsContainer = document.getElementById('presets-pills');

    // -------------------------------------------------------------------------
    // DOM Elements - Media Files (Image, Audio, Video)
    // -------------------------------------------------------------------------
    const imageDropzone = document.getElementById('image-dropzone');
    const imageFileInput = document.getElementById('image-file-input');
    const imagePreviewBox = document.getElementById('image-preview-box');
    const imagePreviewThumb = document.getElementById('image-preview-thumb');
    const imagePreviewName = document.getElementById('image-preview-name');
    const imagePreviewSize = document.getElementById('image-preview-size');
    const btnScanImage = document.getElementById('btn-scan-image');
    const btnClearImage = document.getElementById('btn-clear-image');

    const audioDropzone = document.getElementById('audio-dropzone');
    const audioFileInput = document.getElementById('audio-file-input');
    const audioPreviewBox = document.getElementById('audio-preview-box');
    const audioPreviewPlayer = document.getElementById('audio-preview-player');
    const audioPreviewName = document.getElementById('audio-preview-name');
    const audioPreviewSize = document.getElementById('audio-preview-size');
    const btnScanAudio = document.getElementById('btn-scan-audio');
    const btnClearAudio = document.getElementById('btn-clear-audio');

    const videoDropzone = document.getElementById('video-dropzone');
    const videoFileInput = document.getElementById('video-file-input');
    const videoPreviewBox = document.getElementById('video-preview-box');
    const videoPreviewPlayer = document.getElementById('video-preview-player');
    const videoPreviewName = document.getElementById('video-preview-name');
    const videoPreviewSize = document.getElementById('video-preview-size');
    const btnScanVideo = document.getElementById('btn-scan-video');
    const btnClearVideo = document.getElementById('btn-clear-video');

    let currentSelectedImage = null;
    let currentSelectedAudio = null;
    let currentSelectedVideo = null;
    let lastAnalysisReport = null;

    // -------------------------------------------------------------------------
    // States & Output Panels
    // -------------------------------------------------------------------------
    const idleState = document.getElementById('idle-state');
    const loadingState = document.getElementById('loading-state');
    const loadingStatusText = document.getElementById('loading-status-text');
    const resultState = document.getElementById('result-state');

    // Stats
    const statTotalEl = document.getElementById('stat-total');
    const statScamEl = document.getElementById('stat-scam');
    const statLegitEl = document.getElementById('stat-legit');
    const statAccuracyEl = document.getElementById('stat-accuracy');

    // Result Header & Banners
    const resultModalityBadge = document.getElementById('result-modality-badge');
    const scanTimestampEl = document.getElementById('scan-timestamp');
    const scanIdText = document.getElementById('scan-id-text');
    const targetAssetName = document.getElementById('target-asset-name');
    const primaryBanner = document.getElementById('primary-banner');
    const bannerIcon = document.getElementById('banner-icon');
    const bannerHeading = document.getElementById('banner-heading');
    const bannerSubtext = document.getElementById('banner-subtext');

    // Metrics
    const resultClassification = document.getElementById('result-classification');
    const resultThreatCategory = document.getElementById('result-threat-category');
    const resultConfidence = document.getElementById('result-confidence');
    const confidenceBar = document.getElementById('confidence-bar');
    const resultRisk = document.getElementById('result-risk');
    const recommendedActionText = document.getElementById('recommended-action-text');
    const recommendedActionBox = document.getElementById('recommended-action-box');

    // Dynamic Sections
    const probabilitySection = document.getElementById('probability-section');
    const probRatioText = document.getElementById('prob-ratio-text');
    const probLegitBar = document.getElementById('prob-legit-bar');
    const probScamBar = document.getElementById('prob-scam-bar');

    const technicalForensicsGrid = document.getElementById('technical-forensics-grid');
    const indicatorsList = document.getElementById('indicators-list');
    const linksSection = document.getElementById('links-section');
    const linksContainer = document.getElementById('links-container');
    const reasonsList = document.getElementById('reasons-list');

    // Action Buttons
    const btnDownloadPdf = document.getElementById('btn-download-pdf');
    const btnExportJson = document.getElementById('btn-export-json');
    const btnCopyScanId = document.getElementById('btn-copy-scan-id');

    // Educational Section
    const toggleEduBtn = document.getElementById('toggle-edu-btn');
    const eduContent = document.getElementById('edu-content');

    // -------------------------------------------------------------------------
    // Error Toast Helper – replaces raw alert() for scan errors
    // -------------------------------------------------------------------------
    function showScanError(message, errorType) {
        // errorType: 'quota' | 'validation' | 'auth' | 'error'
        const existing = document.querySelector('.scan-error-toast');
        if (existing) existing.remove();

        const toast = document.createElement('div');
        toast.className = 'scan-error-toast';

        let icon = '⚠️';
        let title = 'Scan Error';
        let bgColor = 'var(--charcoal-black, #0e1116)';

        if (errorType === 'quota') {
            icon = '🔒';
            title = 'Daily Scan Limit Reached';
            bgColor = 'var(--amber-warn, #b45309)';
        } else if (errorType === 'validation') {
            icon = '📄';
            title = 'Invalid File';
            bgColor = 'var(--red-threat, #c5221f)';
        } else if (errorType === 'auth') {
            icon = '🔑';
            title = 'Authentication Required';
            bgColor = 'var(--primary, #0062ff)';
        }

        toast.style.cssText = `
            position: fixed; top: 20px; right: 20px; z-index: 100000;
            max-width: 420px; padding: 16px 20px;
            background: ${bgColor}; color: #fff;
            border-radius: 10px; box-shadow: 0 8px 30px rgba(0,0,0,0.25);
            font-family: var(--font-body, sans-serif); font-size: 0.9rem;
            display: flex; align-items: flex-start; gap: 12px;
            animation: slideInRight 0.35s ease;
        `;

        toast.innerHTML = `
            <span style="font-size: 1.4rem; flex-shrink: 0;">${icon}</span>
            <div style="flex: 1;">
                <div style="font-weight: 700; margin-bottom: 4px;">${title}</div>
                <div style="opacity: 0.9; font-size: 0.84rem; line-height: 1.4;">${escapeHTML(message)}</div>
            </div>
            <button onclick="this.parentElement.remove()" style="background:none; border:none; color:#fff; font-size:1.2rem; cursor:pointer; padding:0; opacity:0.7;">&times;</button>
        `;

        document.body.appendChild(toast);
        setTimeout(() => { if (toast.parentElement) toast.remove(); }, 8000);
    }

    // -------------------------------------------------------------------------
    // 1. Initialization
    // -------------------------------------------------------------------------
    async function init() {
        await Promise.all([
            fetchStats(),
            fetchSamples()
        ]);
        updateCounters();
        setupModalityTabs();
        setupDragAndDrop();
        setupDemoSamples();
        setupHistoryModal();

        // Wire the Clear Results button in the report header
        const btnClearResults = document.getElementById('btn-clear-results');
        if (btnClearResults) {
            btnClearResults.addEventListener('click', resetResultState);
        }
    }

    async function fetchStats() {
        try {
            const res = await fetch('/api/stats');
            const data = await res.json();
            if (data.status === 'success') {
                updateStatsUI(data.stats);
            }
        } catch (err) {
            console.warn('Could not fetch stats:', err);
        }
    }

    async function fetchMetrics() {
        try {
            const res = await fetch('/api/metrics');
            const data = await res.json();
            if (data.status === 'success' && data.metrics) {
                const m = data.metrics;
                if (statAccuracyEl) statAccuracyEl.textContent = `${m.accuracy}%`;
            }
        } catch (err) {
            console.warn('Could not fetch metrics:', err);
        }
    }

    async function fetchSamples() {
        try {
            const res = await fetch('/api/samples');
            const data = await res.json();
            if (data.status === 'success' && Array.isArray(data.samples) && presetsContainer) {
                presetsContainer.innerHTML = '';
                data.samples.forEach(sample => {
                    const btn = document.createElement('button');
                    btn.type = 'button';
                    btn.className = `pill ${sample.label === 'Scam' ? 'pill-scam' : 'pill-legit'}`;
                    btn.textContent = `${sample.label === 'Scam' ? '🚨' : '✔'} ${sample.title}`;
                    btn.addEventListener('click', () => {
                        messageInput.value = sample.message;
                        updateCounters();
                        scanTextMessage();
                    });
                    presetsContainer.appendChild(btn);
                });
            }
        } catch (err) {
            console.warn('Could not fetch preset samples:', err);
        }
    }

    function updateStatsUI(stats) {
        if (!stats) return;
        if (statTotalEl) statTotalEl.textContent = stats.total_scanned ?? 0;
        if (statScamEl) statScamEl.textContent = stats.threats_detected ?? stats.suspicious_count ?? 0;
        if (statLegitEl) statLegitEl.textContent = stats.safe_verified ?? stats.legitimate_count ?? 0;
        if (statAccuracyEl && stats.model_accuracy) statAccuracyEl.textContent = `${stats.model_accuracy}%`;
    }

    // -------------------------------------------------------------------------
    // 2. Modality Tab Switching
    // -------------------------------------------------------------------------
    function setupModalityTabs() {
        const tabs = document.querySelectorAll('.workspace-tabs .tab-btn');
        const panels = {
            'text': document.getElementById('panel-text'),
            'image': document.getElementById('panel-image'),
            'audio': document.getElementById('panel-audio'),
            'video': document.getElementById('panel-video')
        };

        tabs.forEach(tab => {
            tab.addEventListener('click', () => {
                tabs.forEach(t => t.classList.remove('active'));
                tab.classList.add('active');

                const mode = tab.getAttribute('data-mode');
                Object.keys(panels).forEach(key => {
                    if (panels[key]) {
                        if (key === mode) {
                            panels[key].classList.remove('hidden');
                        } else {
                            panels[key].classList.add('hidden');
                        }
                    }
                });

                // Update badge placeholder and clear stale results from another modality
                resetResultState();
                if (resultModalityBadge) {
                    resultModalityBadge.textContent = mode.toUpperCase();
                    resultModalityBadge.className = `modality-badge-indicator modality-badge-${mode}`;
                }
            });
        });
    }

    // -------------------------------------------------------------------------
    // 3. Text Message Scanning Logic
    // -------------------------------------------------------------------------
    function updateCounters() {
        if (!messageInput) return;
        const text = messageInput.value;
        if (charCountEl) charCountEl.textContent = text.length;
        if (wordCountEl) wordCountEl.textContent = text.trim() ? text.trim().split(/\s+/).length : 0;
    }

    if (messageInput) {
        messageInput.addEventListener('input', updateCounters);
    }

    if (btnPaste && messageInput) {
        btnPaste.addEventListener('click', async () => {
            try {
                const clipboardText = await navigator.clipboard.readText();
                if (clipboardText) {
                    messageInput.value = clipboardText;
                    updateCounters();
                }
            } catch (e) {
                alert('Clipboard access denied or unsupported. Please use Ctrl+V / Cmd+V.');
            }
        });
    }

    // Text / Document (.txt, .csv, .pdf) Pre-Scan Preview & Upload
    const textFileInput = document.getElementById('text-file-input');
    const btnUploadTextFile = document.getElementById('btn-upload-text-file');
    const textFilePreviewBox = document.getElementById('text-file-preview-box');
    const textFilePreviewName = document.getElementById('text-file-preview-name');
    const textFilePreviewSize = document.getElementById('text-file-preview-size');
    const textFilePreviewSnippet = document.getElementById('text-file-preview-snippet');
    const pdfPreviewFrame = document.getElementById('pdf-preview-frame');
    const btnReplaceTextFile = document.getElementById('btn-replace-text-file');
    const btnRemoveTextFile = document.getElementById('btn-remove-text-file');
    let currentSelectedTextDoc = null;

    function revokeMediaBlobUrl(el) {
        if (!el) return;
        const src = el.getAttribute('src') || el.src || '';
        if (src.startsWith('blob:')) {
            URL.revokeObjectURL(src);
        }
        el.removeAttribute('src');
        if (typeof el.load === 'function') {
            try { el.load(); } catch (_) {}
        }
    }

    function hasAllowedExtension(filename, allowedExts) {
        const lower = (filename || '').toLowerCase();
        return allowedExts.some(ext => lower.endsWith(ext));
    }

    function clearTextFileSelection() {
        currentSelectedTextDoc = null;
        if (textFileInput) textFileInput.value = '';
        if (textFilePreviewBox) textFilePreviewBox.classList.remove('active');
        if (textFilePreviewSnippet) {
            textFilePreviewSnippet.textContent = '';
            textFilePreviewSnippet.classList.add('hidden');
        }
        if (pdfPreviewFrame) {
            revokeMediaBlobUrl(pdfPreviewFrame);
            pdfPreviewFrame.classList.add('hidden');
        }
    }

    function handleTextDocumentFile(file) {
        if (!file) return;
        const allowed = ['.txt', '.csv', '.pdf'];
        if (!hasAllowedExtension(file.name, allowed)) {
            showScanError(`Unsupported document format. Allowed formats: ${allowed.join(', ')}`, 'validation');
            if (textFileInput) textFileInput.value = '';
            return;
        }
        if (file.size > MAX_FILE_SIZE_BYTES) {
            showScanError(`Document exceeds maximum permitted size of 100 MB (${formatBytes(file.size)}).`, 'validation');
            if (textFileInput) textFileInput.value = '';
            return;
        }
        clearTextFileSelection();
        currentSelectedTextDoc = file;
        resetResultState();
        if (textFilePreviewName) textFilePreviewName.textContent = file.name;
        if (textFilePreviewSize) textFilePreviewSize.textContent = formatBytes(file.size);
        if (textFilePreviewBox) textFilePreviewBox.classList.add('active');

        if (file.name.toLowerCase().endsWith('.pdf')) {
            if (pdfPreviewFrame) {
                const pdfUrl = URL.createObjectURL(file);
                pdfPreviewFrame.src = pdfUrl;
                pdfPreviewFrame.classList.remove('hidden');
            }
        } else {
            const reader = new FileReader();
            reader.onload = (ev) => {
                const content = String(ev.target?.result || '');
                const previewText = content.length > 4000 ? `${content.slice(0, 4000)}\n... (truncated preview)` : content;
                if (textFilePreviewSnippet) {
                    textFilePreviewSnippet.textContent = previewText || '(Empty text file)';
                    textFilePreviewSnippet.classList.remove('hidden');
                }
                if (messageInput && file.name.toLowerCase().endsWith('.txt')) {
                    messageInput.value = content.slice(0, 8000);
                    updateCounters();
                }
            };
            reader.readAsText(file.slice(0, 128 * 1024));
        }
    }

    if (btnUploadTextFile && textFileInput) {
        btnUploadTextFile.addEventListener('click', () => {
            textFileInput.value = '';
            textFileInput.click();
        });
        textFileInput.addEventListener('change', (e) => {
            if (e.target.files && e.target.files[0]) handleTextDocumentFile(e.target.files[0]);
        });
    }
    if (btnReplaceTextFile && textFileInput) {
        btnReplaceTextFile.addEventListener('click', () => {
            textFileInput.value = '';
            textFileInput.click();
        });
    }
    if (btnRemoveTextFile) {
        btnRemoveTextFile.addEventListener('click', () => {
            clearTextFileSelection();
            resetResultState();
        });
    }

    if (btnClear && messageInput) {
        btnClear.addEventListener('click', () => {
            messageInput.value = '';
            clearTextFileSelection();
            updateCounters();
            resetResultState();
        });
    }

    async function scanTextMessage() {
        if (currentSelectedTextDoc) {
            try {
                const res = await uploadFileWithProgress(
                    '/api/scan-file',
                    currentSelectedTextDoc,
                    "Uploading document for threat inspection...",
                    "Extracting text & analyzing document payload..."
                );
                const data = res.data;
                if (data && data.status === 'success') {
                    cachedHistoryItems = [];
                    renderResult(data.analysis);
                    if (data.updated_stats) updateStatsUI(data.updated_stats);
                } else {
                    const errCategory = res.status === 429 ? 'quota' : (res.status === 400 || res.status === 413 ? 'validation' : 'error');
                    showScanError(data?.message || 'Document scan failed.', errCategory);
                    setLoading(false);
                }
            } catch (err) {
                console.error(err);
                showScanError(err.message || 'Network error during document scan.', 'error');
                setLoading(false);
            }
            return;
        }

        const text = messageInput.value.trim();
        if (!text) {
            alert('Please paste or type an SMS, email, or message transcript to inspect.');
            messageInput.focus();
            return;
        }

        setLoading(true, "Tokenizing text & running dual ML + Heuristic engines...");
        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': getCsrfToken()
                },
                body: JSON.stringify({ message: text })
            });

            if (response.status === 401) {
                showScanError('Session expired. Please sign in again.', 'auth');
                window.location.href = '/login';
                return;
            }

            const data = await response.json();
            if (data.status === 'success') {
                data.analysis.modality = 'text';
                renderResult(data.analysis);
                if (data.updated_stats) updateStatsUI(data.updated_stats);
            } else {
                showScanError(data.message || 'Analysis failed.', response.status === 429 ? 'quota' : (response.status === 400 ? 'validation' : 'error'));
                setLoading(false);
            }
        } catch (err) {
            console.error('Scan request error:', err);
            showScanError('Network error while communicating with SecureSync backend.', 'error');
            setLoading(false);
        }
    }

    if (btnScan) {
        btnScan.addEventListener('click', scanTextMessage);
    }

    // -------------------------------------------------------------------------
    // 4. File Drag & Drop Handlers (Image, Audio, Video)
    // -------------------------------------------------------------------------
    function setupDragAndDrop() {
        // Image setup
        if (imageDropzone && imageFileInput) {
            imageDropzone.addEventListener('click', () => {
                imageFileInput.value = '';
                imageFileInput.click();
            });
            imageFileInput.addEventListener('change', (e) => {
                if (e.target.files && e.target.files[0]) handleImageFile(e.target.files[0]);
            });
            bindDropzoneEvents(imageDropzone, handleImageFile);
        }

        // Audio setup
        if (audioDropzone && audioFileInput) {
            audioDropzone.addEventListener('click', () => {
                audioFileInput.value = '';
                audioFileInput.click();
            });
            audioFileInput.addEventListener('change', (e) => {
                if (e.target.files && e.target.files[0]) handleAudioFile(e.target.files[0]);
            });
            bindDropzoneEvents(audioDropzone, handleAudioFile);
        }

        // Video setup
        if (videoDropzone && videoFileInput) {
            videoDropzone.addEventListener('click', () => {
                videoFileInput.value = '';
                videoFileInput.click();
            });
            videoFileInput.addEventListener('change', (e) => {
                if (e.target.files && e.target.files[0]) handleVideoFile(e.target.files[0]);
            });
            bindDropzoneEvents(videoDropzone, handleVideoFile);
        }

        // Bulk chat dropzone
        const bulkDropzone = document.getElementById('bulk-dropzone');
        const bulkFileInput = document.getElementById('bulk-file-input');
        if (bulkDropzone && bulkFileInput) {
            bulkDropzone.addEventListener('click', () => bulkFileInput.click());
            bulkFileInput.addEventListener('change', (e) => {
                if (e.target.files && e.target.files[0]) processUploadedFile(e.target.files[0]);
            });
            bindDropzoneEvents(bulkDropzone, processUploadedFile);
        }
    }

    function bindDropzoneEvents(zone, handler) {
        ['dragenter', 'dragover'].forEach(eventName => {
            zone.addEventListener(eventName, (e) => {
                e.preventDefault();
                zone.classList.add('dragover');
            });
        });
        ['dragleave', 'drop'].forEach(eventName => {
            zone.addEventListener(eventName, (e) => {
                e.preventDefault();
                zone.classList.remove('dragover');
            });
        });
        zone.addEventListener('drop', (e) => {
            if (e.dataTransfer.files && e.dataTransfer.files[0]) {
                handler(e.dataTransfer.files[0]);
            }
        });
    }

    const MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024; // 100 MB Limit

    function formatBytes(bytes) {
        if (!bytes) return '0 KB';
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }

    /**
     * Uploads file with real-time byte progress reporting and graceful error handling.
     */
    function uploadFileWithProgress(url, file, initialMessage, processingMessage) {
        return new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open('POST', url, true);
            xhr.setRequestHeader('Cache-Control', 'no-cache, no-store');
            const csrfTok = getCsrfToken();
            if (csrfTok) xhr.setRequestHeader('X-CSRF-Token', csrfTok);

            setLoading(true, initialMessage);

            xhr.upload.onprogress = (e) => {
                if (e.lengthComputable && e.total > 0) {
                    const pct = Math.min(100, Math.round((e.loaded / e.total) * 100));
                    const loadedStr = formatBytes(e.loaded);
                    const totalStr = formatBytes(e.total);
                    if (pct < 100) {
                        setLoading(true, `Uploading file: ${pct}% (${loadedStr} / ${totalStr})...`);
                    } else {
                        setLoading(true, processingMessage);
                    }
                }
            };

            xhr.onload = () => {
                if (xhr.status === 401) {
                    window.location.href = '/login';
                    return;
                }
                let data = null;
                try {
                    data = JSON.parse(xhr.responseText);
                } catch (_) {
                    if (xhr.status === 413) {
                        data = { status: 'error', message: 'File exceeds maximum upload size (100 MB). Please choose a file up to 100 MB.' };
                    } else if (xhr.status === 504) {
                        data = { status: 'error', message: 'Request timed out on server. Please try with a smaller file or faster connection.' };
                    } else {
                        data = { status: 'error', message: `Server error (HTTP ${xhr.status}).` };
                    }
                }
                resolve({ status: xhr.status, data });
            };

            xhr.onerror = () => {
                reject(new Error('Network error during file upload. Check connection or file size limit.'));
            };

            xhr.ontimeout = () => {
                reject(new Error('File upload timed out. Please retry or check your network speed.'));
            };

            const formData = new FormData();
            formData.append('file', file);
            xhr.send(formData);
        });
    }

    // Handle Image
    function handleImageFile(file) {
        if (!file) return;
        const allowedImg = ['.jpg', '.jpeg', '.png', '.webp', '.gif', '.bmp'];
        if (!hasAllowedExtension(file.name, allowedImg)) {
            showScanError(`Unsupported image format. Allowed formats: ${allowedImg.join(', ')}`, 'validation');
            if (imageFileInput) imageFileInput.value = '';
            return;
        }
        if (file.size > MAX_FILE_SIZE_BYTES) {
            showScanError(`Image file exceeds maximum permitted size of 100 MB (${formatBytes(file.size)}). Please choose a file up to 100 MB.`, 'validation');
            if (imageFileInput) imageFileInput.value = '';
            return;
        }
        currentSelectedImage = file;
        // Clear any previous scan result so stale data is never shown for a newly selected image
        resetResultState();
        if (imagePreviewBox && imagePreviewThumb && imagePreviewName && imagePreviewSize) {
            revokeMediaBlobUrl(imagePreviewThumb);
            imagePreviewName.textContent = file.name;
            imagePreviewSize.textContent = formatBytes(file.size);
            const url = URL.createObjectURL(file);
            imagePreviewThumb.src = url;
            imagePreviewBox.classList.add('active');
        }
        if (btnScanImage) btnScanImage.disabled = false;
    }

    function clearImageSelection() {
        currentSelectedImage = null;
        if (imageFileInput) imageFileInput.value = '';
        if (imagePreviewThumb) revokeMediaBlobUrl(imagePreviewThumb);
        if (imagePreviewBox) imagePreviewBox.classList.remove('active');
        if (btnScanImage) btnScanImage.disabled = true;
        resetResultState();
    }

    const btnReplaceImage = document.getElementById('btn-replace-image');
    const btnRemoveImage = document.getElementById('btn-remove-image');
    if (btnReplaceImage && imageFileInput) {
        btnReplaceImage.addEventListener('click', () => {
            imageFileInput.value = '';
            imageFileInput.click();
        });
    }
    if (btnRemoveImage) btnRemoveImage.addEventListener('click', clearImageSelection);
    if (btnClearImage) btnClearImage.addEventListener('click', clearImageSelection);

    if (btnScanImage) {
        btnScanImage.addEventListener('click', async () => {
            const uploadedFile = currentSelectedImage;
            if (!uploadedFile) return;
            if (uploadedFile.size > MAX_FILE_SIZE_BYTES) {
                showScanError(`Image file exceeds 100 MB (${formatBytes(uploadedFile.size)}).`, 'validation');
                return;
            }

            resetResultState();
            btnScanImage.disabled = true;

            try {
                const res = await uploadFileWithProgress(
                    '/api/scan/image',
                    uploadedFile,
                    "Preparing image payload for transmission...",
                    "Scanning image for Quishing QR, steganography & trailing bytes..."
                );
                const data = res.data;
                if (data && data.status === 'success' && data.analysis) {
                    cachedHistoryItems = [];
                    renderResult(data.analysis, uploadedFile);
                    if (data.updated_stats) updateStatsUI(data.updated_stats);
                } else {
                    const errCategory = res.status === 429 ? 'quota' : (res.status === 400 || res.status === 413 ? 'validation' : 'error');
                    const errMsg = data?.message || 'Image scan failed. Please verify the file is a valid image.';
                    showResultError(errMsg, errCategory);
                    showScanError(errMsg, errCategory);
                }
            } catch (err) {
                console.error(err);
                const errMsg = err.message || 'Network error during image inspection.';
                showResultError(errMsg, 'error');
                showScanError(errMsg, 'error');
            } finally {
                if (btnScanImage && currentSelectedImage) {
                    btnScanImage.disabled = false;
                }
            }
        });
    }

    // Handle Audio
    function handleAudioFile(file) {
        if (!file) return;
        const allowedAud = ['.wav', '.mp3', '.ogg', '.flac', '.m4a', '.aac'];
        if (!hasAllowedExtension(file.name, allowedAud)) {
            showScanError(`Unsupported audio format. Allowed formats: ${allowedAud.join(', ')}`, 'validation');
            if (audioFileInput) audioFileInput.value = '';
            return;
        }
        if (file.size > MAX_FILE_SIZE_BYTES) {
            showScanError(`Audio file exceeds maximum permitted size of 100 MB (${formatBytes(file.size)}). Please choose a file up to 100 MB.`, 'validation');
            if (audioFileInput) audioFileInput.value = '';
            return;
        }
        currentSelectedAudio = file;
        resetResultState();
        if (audioPreviewBox && audioPreviewPlayer && audioPreviewName && audioPreviewSize) {
            revokeMediaBlobUrl(audioPreviewPlayer);
            audioPreviewName.textContent = file.name;
            audioPreviewSize.textContent = formatBytes(file.size);
            const url = URL.createObjectURL(file);
            audioPreviewPlayer.src = url;
            audioPreviewBox.classList.add('active');
        }
        if (btnScanAudio) btnScanAudio.disabled = false;
    }

    function clearAudioSelection() {
        currentSelectedAudio = null;
        if (audioFileInput) audioFileInput.value = '';
        if (audioPreviewPlayer) revokeMediaBlobUrl(audioPreviewPlayer);
        if (audioPreviewBox) audioPreviewBox.classList.remove('active');
        if (btnScanAudio) btnScanAudio.disabled = true;
        resetResultState();
    }

    const btnReplaceAudio = document.getElementById('btn-replace-audio');
    const btnRemoveAudio = document.getElementById('btn-remove-audio');
    if (btnReplaceAudio && audioFileInput) {
        btnReplaceAudio.addEventListener('click', () => {
            audioFileInput.value = '';
            audioFileInput.click();
        });
    }
    if (btnRemoveAudio) btnRemoveAudio.addEventListener('click', clearAudioSelection);
    if (btnClearAudio) btnClearAudio.addEventListener('click', clearAudioSelection);

    if (btnScanAudio) {
        btnScanAudio.addEventListener('click', async () => {
            if (!currentSelectedAudio) return;
            if (currentSelectedAudio.size > MAX_FILE_SIZE_BYTES) {
                showScanError(`Audio file exceeds 100 MB (${formatBytes(currentSelectedAudio.size)}).`, 'validation');
                return;
            }

            try {
                const res = await uploadFileWithProgress(
                    '/api/scan/audio',
                    currentSelectedAudio,
                    "Streaming audio payload to forensic pipeline...",
                    "Computing FFT spectral roll-off & synthetic voice signatures..."
                );
                const data = res.data;
                if (data && data.status === 'success') {
                    renderResult(data.analysis);
                    if (data.updated_stats) updateStatsUI(data.updated_stats);
                } else {
                    const errCategory = res.status === 429 ? 'quota' : (res.status === 400 || res.status === 413 ? 'validation' : 'error');
                    showScanError(data?.message || 'Audio scan failed.', errCategory);
                    setLoading(false);
                }
            } catch (err) {
                console.error(err);
                showScanError(err.message || 'Network error during audio forensic scan.', 'error');
                setLoading(false);
            }
        });
    }

    // Handle Video
    function handleVideoFile(file) {
        if (!file) return;
        const allowedVid = ['.mp4', '.webm', '.mkv', '.mov', '.avi'];
        if (!hasAllowedExtension(file.name, allowedVid)) {
            showScanError(`Unsupported video format. Allowed formats: ${allowedVid.join(', ')}`, 'validation');
            if (videoFileInput) videoFileInput.value = '';
            return;
        }
        if (file.size > MAX_FILE_SIZE_BYTES) {
            showScanError(`Video file exceeds maximum permitted size of 100 MB (${formatBytes(file.size)}). Please choose a file up to 100 MB.`, 'validation');
            if (videoFileInput) videoFileInput.value = '';
            return;
        }
        currentSelectedVideo = file;
        resetResultState();
        if (videoPreviewBox && videoPreviewPlayer && videoPreviewName && videoPreviewSize) {
            revokeMediaBlobUrl(videoPreviewPlayer);
            videoPreviewPlayer.removeAttribute('poster');
            videoPreviewName.textContent = file.name;
            videoPreviewSize.textContent = formatBytes(file.size);
            const url = URL.createObjectURL(file);
            videoPreviewPlayer.src = url;
            videoPreviewPlayer.onloadeddata = () => {
                try {
                    if (videoPreviewPlayer.videoWidth > 0 && videoPreviewPlayer.videoHeight > 0) {
                        const c = document.createElement('canvas');
                        c.width = Math.min(320, videoPreviewPlayer.videoWidth);
                        c.height = Math.round((c.width / videoPreviewPlayer.videoWidth) * videoPreviewPlayer.videoHeight);
                        c.getContext('2d').drawImage(videoPreviewPlayer, 0, 0, c.width, c.height);
                        videoPreviewPlayer.poster = c.toDataURL('image/jpeg', 0.75);
                    }
                } catch (_) {}
            };
            videoPreviewBox.classList.add('active');
        }
        if (btnScanVideo) btnScanVideo.disabled = false;
    }

    function clearVideoSelection() {
        currentSelectedVideo = null;
        if (videoFileInput) videoFileInput.value = '';
        if (videoPreviewPlayer) {
            revokeMediaBlobUrl(videoPreviewPlayer);
            videoPreviewPlayer.removeAttribute('poster');
        }
        if (videoPreviewBox) videoPreviewBox.classList.remove('active');
        if (btnScanVideo) btnScanVideo.disabled = true;
        resetResultState();
    }

    const btnReplaceVideo = document.getElementById('btn-replace-video');
    const btnRemoveVideo = document.getElementById('btn-remove-video');
    if (btnReplaceVideo && videoFileInput) {
        btnReplaceVideo.addEventListener('click', () => {
            videoFileInput.value = '';
            videoFileInput.click();
        });
    }
    if (btnRemoveVideo) btnRemoveVideo.addEventListener('click', clearVideoSelection);
    if (btnClearVideo) btnClearVideo.addEventListener('click', clearVideoSelection);

    if (btnScanVideo) {
        btnScanVideo.addEventListener('click', async () => {
            if (!currentSelectedVideo) return;
            if (currentSelectedVideo.size > MAX_FILE_SIZE_BYTES) {
                showScanError(`Video file exceeds 100 MB (${formatBytes(currentSelectedVideo.size)}).`, 'validation');
                return;
            }

            try {
                const res = await uploadFileWithProgress(
                    '/api/scan/video',
                    currentSelectedVideo,
                    "Streaming video container to forensic engine...",
                    "Parsing ISO BMFF atoms & deepfake encoder signatures..."
                );
                const data = res.data;
                if (data && data.status === 'success') {
                    renderResult(data.analysis);
                    if (data.updated_stats) updateStatsUI(data.updated_stats);
                } else {
                    const errCategory = res.status === 429 ? 'quota' : (res.status === 400 || res.status === 413 ? 'validation' : 'error');
                    showScanError(data?.message || 'Video scan failed.', errCategory);
                    setLoading(false);
                }
            } catch (err) {
                console.error(err);
                showScanError(err.message || 'Network error during video forensic scan.', 'error');
                setLoading(false);
            }
        });
    }


    // -------------------------------------------------------------------------
    // 5. Interactive Demo Samples for Media
    // -------------------------------------------------------------------------
    function setupDemoSamples() {
        // Image Demos
        const btnDemoImgQuishing = document.getElementById('demo-img-quishing');
        if (btnDemoImgQuishing) {
            btnDemoImgQuishing.addEventListener('click', () => {
                const canvas = document.createElement('canvas');
                canvas.width = 400; canvas.height = 300;
                const ctx = canvas.getContext('2d');
                ctx.fillStyle = '#0f172a'; ctx.fillRect(0, 0, 400, 300);
                ctx.fillStyle = '#ef4444'; ctx.fillRect(20, 20, 360, 40);
                ctx.fillStyle = '#ffffff'; ctx.font = 'bold 16px sans-serif';
                ctx.fillText('URGENT: BANK OF AMERICA SECURITY', 35, 46);
                ctx.fillStyle = '#00f0ff';
                ctx.font = '13px monospace';
                ctx.fillText('Scan QR Code or visit: http://bit.ly/bofa-lock', 35, 120);
                // Draw simulated QR finder pattern squares
                ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 4;
                ctx.strokeRect(150, 150, 80, 80);
                ctx.fillStyle = '#ffffff'; ctx.fillRect(170, 170, 40, 40);

                canvas.toBlob((blob) => {
                    const file = new File([blob], 'quishing_chase_lure.png', { type: 'image/png' });
                    handleImageFile(file);
                    if (btnScanImage) btnScanImage.click();
                }, 'image/png');
            });
        }

        const btnDemoImgBank = document.getElementById('demo-img-bank');
        if (btnDemoImgBank) {
            btnDemoImgBank.addEventListener('click', () => {
                const canvas = document.createElement('canvas');
                canvas.width = 400; canvas.height = 260;
                const ctx = canvas.getContext('2d');
                ctx.fillStyle = '#1e293b'; ctx.fillRect(0, 0, 400, 260);
                ctx.fillStyle = '#f59e0b'; ctx.font = 'bold 18px sans-serif';
                ctx.fillText('PAYPAL INVOICE OVERDUE', 30, 45);
                ctx.fillStyle = '#ffffff'; ctx.font = '13px monospace';
                ctx.fillText('Claim $50,000 refund at http://win-walmart.com', 30, 100);
                ctx.fillText('Photoshop CC 2026 Forensic Layer Attached', 30, 180);

                canvas.toBlob((blob) => {
                    const file = new File([blob], 'paypal_fake_invoice.jpg', { type: 'image/jpeg' });
                    handleImageFile(file);
                    if (btnScanImage) btnScanImage.click();
                }, 'image/jpeg');
            });
        }

        const btnDemoImgSafe = document.getElementById('demo-img-safe');
        if (btnDemoImgSafe) {
            btnDemoImgSafe.addEventListener('click', () => {
                const canvas = document.createElement('canvas');
                canvas.width = 400; canvas.height = 240;
                const ctx = canvas.getContext('2d');
                ctx.fillStyle = '#064e3b'; ctx.fillRect(0, 0, 400, 240);
                ctx.fillStyle = '#34d399'; ctx.font = 'bold 18px sans-serif';
                ctx.fillText('ACADEMIC REPORT DIAGRAM', 30, 50);
                ctx.fillStyle = '#ffffff'; ctx.font = '13px sans-serif';
                ctx.fillText('Normal university research chart. No deceptive links.', 30, 110);

                canvas.toBlob((blob) => {
                    const file = new File([blob], 'authentic_chart.png', { type: 'image/png' });
                    handleImageFile(file);
                    if (btnScanImage) btnScanImage.click();
                }, 'image/png');
            });
        }

        // Audio Demos
        const btnDemoAudDeepfake = document.getElementById('demo-aud-deepfake');
        if (btnDemoAudDeepfake) {
            btnDemoAudDeepfake.addEventListener('click', () => {
                const sampleRate = 22050;
                const duration = 3.5;
                const totalSamples = Math.floor(sampleRate * duration);
                const buffer = new ArrayBuffer(44 + totalSamples * 2);
                const view = new DataView(buffer);

                // Build WAV Header
                writeString(view, 0, 'RIFF');
                view.setUint32(4, 36 + totalSamples * 2, true);
                writeString(view, 8, 'WAVE');
                writeString(view, 12, 'fmt ');
                view.setUint32(16, 16, true);
                view.setUint16(20, 1, true); // PCM
                view.setUint16(22, 1, true); // Mono
                view.setUint32(24, sampleRate, true);
                view.setUint32(28, sampleRate * 2, true);
                view.setUint16(32, 2, true);
                view.setUint16(34, 16, true);
                writeString(view, 36, 'data');
                view.setUint32(40, totalSamples * 2, true);

                // Synthesize audio with artificial neural cutoff
                let offset = 44;
                for (let i = 0; i < totalSamples; i++) {
                    const t = i / sampleRate;
                    const sample = Math.sin(2 * Math.PI * 440 * t) * 0.4 + Math.sin(2 * Math.PI * 880 * t) * 0.2;
                    view.setInt16(offset, sample * 32767, true);
                    offset += 2;
                }

                const blob = new Blob([buffer], { type: 'audio/wav' });
                const file = new File([blob], 'synthetic_voice_elevenlabs.wav', { type: 'audio/wav' });
                handleAudioFile(file);
                if (btnScanAudio) btnScanAudio.click();
            });
        }

        const btnDemoAudVishing = document.getElementById('demo-aud-vishing');
        if (btnDemoAudVishing) {
            btnDemoAudVishing.addEventListener('click', () => {
                const sampleRate = 22050;
                const totalSamples = sampleRate * 3;
                const buffer = new ArrayBuffer(44 + totalSamples * 2 + 100);
                const view = new DataView(buffer);
                writeString(view, 0, 'RIFF');
                view.setUint32(4, 36 + totalSamples * 2, true);
                writeString(view, 8, 'WAVEfmt ');
                view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
                view.setUint32(24, sampleRate, true); view.setUint32(28, sampleRate * 2, true);
                view.setUint16(32, 2, true); view.setUint16(34, 16, true);
                writeString(view, 36, 'data'); view.setUint32(40, totalSamples * 2, true);

                let offset = 44;
                for (let i = 0; i < totalSamples; i++) {
                    const sample = Math.sin(2 * Math.PI * 300 * (i / sampleRate)) * 0.5;
                    view.setInt16(offset, sample * 32767, true);
                    offset += 2;
                }
                // Append simulated vishing metadata tag
                writeString(view, offset, 'TAG_VISHING_BANK_TRANSFER_URGENT_WIRE_MONEY');

                const blob = new Blob([buffer], { type: 'audio/wav' });
                const file = new File([blob], 'vishing_irs_scam_call.wav', { type: 'audio/wav' });
                handleAudioFile(file);
                if (btnScanAudio) btnScanAudio.click();
            });
        }

        const btnDemoAudSafe = document.getElementById('demo-aud-safe');
        if (btnDemoAudSafe) {
            btnDemoAudSafe.addEventListener('click', () => {
                const sampleRate = 44100;
                const totalSamples = sampleRate * 3;
                const buffer = new ArrayBuffer(44 + totalSamples * 2);
                const view = new DataView(buffer);
                writeString(view, 0, 'RIFF'); view.setUint32(4, 36 + totalSamples * 2, true);
                writeString(view, 8, 'WAVEfmt '); view.setUint32(16, 16, true);
                view.setUint16(20, 1, true); view.setUint16(22, 1, true);
                view.setUint32(24, sampleRate, true); view.setUint32(28, sampleRate * 2, true);
                view.setUint16(32, 2, true); view.setUint16(34, 16, true);
                writeString(view, 36, 'data'); view.setUint32(40, totalSamples * 2, true);

                let offset = 44;
                for (let i = 0; i < totalSamples; i++) {
                    const t = i / sampleRate;
                    const sample = Math.sin(2 * Math.PI * 220 * t) * 0.3 * (1 - Math.cos(2 * Math.PI * t / 3));
                    view.setInt16(offset, sample * 32767, true);
                    offset += 2;
                }

                const blob = new Blob([buffer], { type: 'audio/wav' });
                const file = new File([blob], 'organic_speech_sample.wav', { type: 'audio/wav' });
                handleAudioFile(file);
                if (btnScanAudio) btnScanAudio.click();
            });
        }

        // Video Demos
        const btnDemoVidDeepfake = document.getElementById('demo-vid-deepfake');
        if (btnDemoVidDeepfake) {
            btnDemoVidDeepfake.addEventListener('click', () => {
                // Synthesize simulated MP4 container bytes with neural tool atom
                const buf = new Uint8Array(2048);
                const encoder = new TextEncoder();
                const fakeAtoms = '....ftypmp42....moov....mdat....encoder:Lavf58.20.100 tool:SADTALKER_AI_FACE_SWAP';
                buf.set(encoder.encode(fakeAtoms), 0);
                const blob = new Blob([buf], { type: 'video/mp4' });
                const file = new File([blob], 'deepfake_avatar_sadtalker.mp4', { type: 'video/mp4' });
                handleVideoFile(file);
                if (btnScanVideo) btnScanVideo.click();
            });
        }

        const btnDemoVidAvsync = document.getElementById('demo-vid-avsync');
        if (btnDemoVidAvsync) {
            btnDemoVidAvsync.addEventListener('click', () => {
                const buf = new Uint8Array(2048);
                const encoder = new TextEncoder();
                const fakeAtoms = '....ftypisom....mdat....moov....tool:WAV2LIP_SYNTHESIS_DRIFT';
                buf.set(encoder.encode(fakeAtoms), 0);
                const blob = new Blob([buf], { type: 'video/mp4' });
                const file = new File([blob], 'wav2lip_speech_drift.mp4', { type: 'video/mp4' });
                handleVideoFile(file);
                if (btnScanVideo) btnScanVideo.click();
            });
        }

        const btnDemoVidSafe = document.getElementById('demo-vid-safe');
        if (btnDemoVidSafe) {
            btnDemoVidSafe.addEventListener('click', () => {
                const buf = new Uint8Array(2048);
                const encoder = new TextEncoder();
                const fakeAtoms = '....ftypmp42....moov....mdat....genuine_camera_capture_avc1';
                buf.set(encoder.encode(fakeAtoms), 0);
                const blob = new Blob([buf], { type: 'video/mp4' });
                const file = new File([blob], 'genuine_camera_clip.mp4', { type: 'video/mp4' });
                handleVideoFile(file);
                if (btnScanVideo) btnScanVideo.click();
            });
        }
    }

    function writeString(view, offset, string) {
        for (let i = 0; i < string.length; i++) {
            view.setUint8(offset + i, string.charCodeAt(i));
        }
    }

    // -------------------------------------------------------------------------
    // 6. UI State Management & Threat Report Rendering
    // -------------------------------------------------------------------------
    const errorState = document.getElementById('error-state');
    const errorStateTitle = document.getElementById('error-state-title');
    const errorStateMessage = document.getElementById('error-state-message');

    function setLoading(isLoading, text = "Computing threat analysis...") {
        if (isLoading) {
            if (idleState) idleState.classList.add('hidden');
            if (resultState) resultState.classList.add('hidden');
            if (errorState) errorState.classList.add('hidden');
            if (loadingState) loadingState.classList.remove('hidden');
            if (loadingStatusText) loadingStatusText.textContent = text;
        } else {
            if (loadingState) loadingState.classList.add('hidden');
        }
    }

    function showResultError(message, errorType = 'error') {
        lastAnalysisReport = null;
        if (idleState) idleState.classList.add('hidden');
        if (loadingState) loadingState.classList.add('hidden');
        if (resultState) resultState.classList.add('hidden');
        if (scanTimestampEl) scanTimestampEl.textContent = 'Error';
        if (scanIdText) scanIdText.textContent = 'SCN-ERROR';
        if (errorState) {
            errorState.classList.remove('hidden');
            if (errorStateTitle) {
                errorStateTitle.textContent = errorType === 'validation' ? 'Invalid or Corrupted Image' :
                    (errorType === 'quota' ? 'Daily Scan Limit Reached' : 'Image Analysis Failed');
            }
            if (errorStateMessage) {
                errorStateMessage.textContent = message || 'Unable to analyze the uploaded image. Please try again.';
            }
        }
    }

    function resetResultState() {
        if (idleState) idleState.classList.remove('hidden');
        if (loadingState) loadingState.classList.add('hidden');
        if (resultState) resultState.classList.add('hidden');
        if (errorState) errorState.classList.add('hidden');
        if (scanTimestampEl) scanTimestampEl.textContent = 'Standby';
        if (scanIdText) scanIdText.textContent = 'SCN-STANDBY';
        lastAnalysisReport = null;
        // Clear image preview
        const imgPreview = document.getElementById('result-image-preview');
        const imgThumb = document.getElementById('result-image-thumb');
        const imgLabel = document.getElementById('result-image-label');
        if (imgPreview) imgPreview.style.display = 'none';
        if (imgLabel) imgLabel.textContent = '';
        if (imgThumb && imgThumb.src && imgThumb.src.startsWith('blob:')) {
            URL.revokeObjectURL(imgThumb.src);
            imgThumb.src = '';
        }
    }

    // -------------------------------------------------------------------------
    // Helper: Build Simple Everyday Summary for Non-Technical Users (5-Sec Rule)
    // -------------------------------------------------------------------------
    function generateSimpleReportSummary(report, modality) {
        const isThreat = Boolean(report.is_threat || report.is_scam || report.threat_detected);
        const rawScore = Number(report.risk_score ?? report.confidence ?? 0);
        const rawLevel = String(report.risk_level || (isThreat ? 'HIGH' : 'LOW')).toUpperCase();

        // 1. Simple Risk Level: Low Risk, Medium Risk, High Risk (unchanged calculations)
        let simpleRiskLevel = 'Low Risk';
        let simpleRiskClass = 'simple-risk-low';
        if (rawLevel === 'CRITICAL' || rawLevel === 'HIGH' || rawScore >= 60) {
            simpleRiskLevel = 'High Risk';
            simpleRiskClass = 'simple-risk-high';
        } else if (rawLevel === 'MEDIUM' || (rawScore >= 35 && rawScore < 60)) {
            simpleRiskLevel = 'Medium Risk';
            simpleRiskClass = 'simple-risk-medium';
        }

        // 2. Large Clear Hero Result Banner
        // GREEN: "SAFE – No major threat found"
        // RED: "DANGEROUS – Threat detected"
        // YELLOW: "BE CAREFUL – Something looks suspicious"
        let heroTitle = 'SAFE – No major threat found';
        let heroIcon = '✔';
        let heroClass = 'simple-hero-safe';

        if (isThreat || simpleRiskLevel === 'High Risk') {
            heroTitle = 'DANGEROUS – Threat detected';
            heroIcon = '🚨';
            heroClass = 'simple-hero-threat';
        } else if (simpleRiskLevel === 'Medium Risk') {
            heroTitle = 'BE CAREFUL – Something looks suspicious';
            heroIcon = '⚠️';
            heroClass = 'simple-hero-warn';
        }

        // 3. Content Type & Payment Receipt Checks
        const rcData = report.payment_receipt_assessment || report.payment_receipt_analysis;
        const isPayment = Boolean(rcData && rcData.is_payment_receipt);
        const isPaymentFraud = Boolean(rcData && rcData.receipt_fraud_detected);
        const contentType = (report.image_content_type || report.forensic_details?.image_content_type || '').toLowerCase();
        const isResumeDoc = contentType === 'resume_document';
        const isCertDoc = contentType === 'certificate_document';
        const isIdDoc = contentType === 'identity_document';
        const isInvoiceDoc = contentType === 'invoice_document';

        // 4. "What did we find?" (1-2 simple sentences)
        let whatFound = '';
        if (isPayment) {
            if (isPaymentFraud) {
                whatFound = 'This appears to be an edited or fabricated payment receipt. Several visual details, fonts, or reference numbers look altered.';
            } else {
                whatFound = 'We analyzed this payment receipt image and found no signs of visual tampering, reference forgery, or fake app templates.';
            }
        } else if (isThreat || simpleRiskLevel === 'High Risk') {
            const cat = (report.threat_category || 'security threat').toLowerCase();
            if (cat.includes('phish') || cat.includes('lure')) {
                whatFound = 'We found deceptive elements commonly used in phishing scams designed to steal login credentials or financial information.';
            } else if (cat.includes('ai') || cat.includes('deepfake') || cat.includes('synthetic')) {
                whatFound = 'We detected strong indicators of synthetic or AI-generated manipulation in this content.';
            } else if (cat.includes('qr') || cat.includes('quish')) {
                whatFound = 'This QR code contains a suspicious link that may redirect you to an unsafe or deceptive website.';
            } else {
                whatFound = `We detected dangerous signs of a scam or manipulated content (${report.threat_category || 'High Risk Threat'}).`;
            }
        } else if (simpleRiskLevel === 'Medium Risk') {
            whatFound = isResumeDoc
                ? 'We scanned this resume/CV document image and found some unusual links or structural elements that warrant verification.'
                : (isCertDoc
                    ? 'We scanned this certificate image and found some unusual elements or unverified links that warrant verification.'
                    : 'We found some unusual patterns or unverified links that require caution, but no confirmed malicious payload.');
        } else {
            if (isResumeDoc) {
                whatFound = 'We scanned this resume/CV document image for hidden payloads, suspicious QR codes, malicious links, and tampering — none were found.';
            } else if (isCertDoc) {
                whatFound = 'We scanned this certificate image for hidden payloads, suspicious QR codes, and tampering — none were found.';
            } else if (isIdDoc) {
                whatFound = 'We scanned this identity document image for hidden payloads, suspicious QR codes, and tampering — none were found.';
            } else if (isInvoiceDoc) {
                whatFound = 'We scanned this invoice document image for malicious links, QR codes, and hidden payloads — none were found.';
            } else {
                whatFound = 'We checked this content thoroughly and found no signs of malicious activity, scams, or deception.';
            }
        }

        // 5. "Why are we showing this result?" (Plain language main reason)
        let whyResult = '';
        const reasons = report.why_flagged || report.reasons || report.detection_reasons || [];
        const firstReason = Array.isArray(reasons) && reasons.length > 0 ? reasons[0] : '';

        if (isPaymentFraud) {
            whyResult = rcData.primary_fraud_reason || 'The transaction reference format, font spacing, or visual alignment does not match authentic bank receipts.';
        } else if (isThreat || simpleRiskLevel === 'High Risk') {
            if (firstReason) {
                whyResult = firstReason;
            } else if (report.indicators && report.indicators.length > 0) {
                whyResult = report.indicators.map(i => (typeof i === 'string' ? i : i.name)).slice(0, 2).join('; ');
            } else {
                whyResult = 'Multiple high-risk markers and deception signatures were identified during analysis.';
            }
        } else if (simpleRiskLevel === 'Medium Risk') {
            whyResult = firstReason || 'Some elements could not be fully verified or contain uncommon formatting patterns.';
        } else {
            whyResult = 'All structural security checks, formatting patterns, and safety indicators passed with normal clean values.';
        }

        // Clean up any dense technical terms from whyResult for everyday reading
        whyResult = whyResult
            .replace(/Shannon Information Entropy [0-9.]+/gi, 'visual data density')
            .replace(/FFmpeg|libavformat|EXIF|Steganography/gi, 'file metadata')
            .replace(/SSRF defenses/gi, 'web safety protection')
            .replace(/HMAC-SHA256/gi, 'digital seal');

        // 6. "What should you do?" (Clear direct recommendation)
        let whatToDo = '';
        if (isPayment) {
            whatToDo = 'Verify the payment directly inside your official banking or payment app. Never hand over goods or services based only on a screenshot.';
        } else if (isThreat || simpleRiskLevel === 'High Risk') {
            if (modality === 'url' || modality === 'qr' || (report.inspected_links && report.inspected_links.length > 0)) {
                whatToDo = 'Do not click any links, scan any QR codes, or enter credentials. Delete or report the content immediately and verify via an official website.';
            } else if (modality === 'text') {
                whatToDo = 'Do not reply, click links, or share OTPs, passwords, or bank details. Block the sender and contact the organization directly via its official number.';
            } else {
                whatToDo = 'Avoid opening, forwarding, or trusting this suspicious file. Quarantine it and verify its authenticity through an independent trusted channel.';
            }
        } else if (simpleRiskLevel === 'Medium Risk') {
            whatToDo = 'Proceed with caution. Independently verify the sender, embedded links, or document source before sharing sensitive information or taking action.';
        } else {
            if (isResumeDoc || isCertDoc || isIdDoc) {
                whatToDo = 'Document passed static security checks. Standard practice: confirm sender identity and verify any external portfolio/credential links before trusting.';
            } else if (modality === 'text') {
                whatToDo = 'Content appears safe. Continue normally, and still avoid sharing passwords, OTPs, or financial details unless you initiated the request.';
            } else {
                whatToDo = 'No threats detected. You can proceed safely while continuing standard verification for unexpected files or external links.';
            }
        }

        const contentCategory = report.content_label || report.threat_category || (
            modality === 'text' ? (isThreat ? 'Suspicious / Scam Message' : 'Legitimate Communication') : `${modality.toUpperCase()} Asset`
        );

        return {
            heroTitle,
            heroIcon,
            heroClass,
            simpleRiskLevel,
            simpleRiskClass,
            riskScore: Math.round(rawScore),
            contentCategory,
            whatFound,
            whyResult,
            whatToDo,
            isPayment,
            isPaymentFraud,
            fraudReason: isPaymentFraud ? (rcData.primary_fraud_reason || 'Tampering or fabrication indicators detected.') : ''
        };
    }

    function renderResult(report, uploadedFile = null) {
        lastAnalysisReport = report;
        setLoading(false);
        if (errorState) errorState.classList.add('hidden');
        if (resultState) resultState.classList.remove('hidden');
        if (scanTimestampEl) scanTimestampEl.textContent = new Date().toLocaleTimeString();

        const modality = (report.modality || 'text').toLowerCase();
        const isThreat = report.is_threat || report.is_scam;

        // Simple Everyday Summary (Human-Centric Layer)
        const simple = generateSimpleReportSummary(report, modality);

        // Update Simple Hero Banner (Detection Summary)
        const heroEl = document.getElementById('simple-result-hero');
        const heroTitleEl = document.getElementById('simple-hero-title');
        const heroConclusionEl = document.getElementById('simple-hero-conclusion');
        const heroIconEl = document.getElementById('simple-hero-icon');
        const simpleRiskEl = document.getElementById('simple-risk-pill');
        const simpleCategoryEl = document.getElementById('simple-category-pill');
        const simpleScanIdEl = document.getElementById('simple-scan-id-text');

        if (heroEl) {
            heroEl.className = `simple-result-hero ${simple.heroClass}`;
        }
        if (heroTitleEl) {
            heroTitleEl.textContent = simple.heroTitle;
        }
        if (heroConclusionEl) {
            heroConclusionEl.textContent = simple.whatFound;
        }
        if (heroIconEl) {
            heroIconEl.textContent = simple.heroIcon;
        }
        if (simpleRiskEl) {
            simpleRiskEl.textContent = `${simple.simpleRiskLevel} · ${simple.riskScore}/100`;
            simpleRiskEl.className = `simple-risk-pill ${simple.simpleRiskClass}`;
        }
        if (simpleCategoryEl) {
            simpleCategoryEl.textContent = `Category: ${simple.contentCategory}`;
        }
        if (simpleScanIdEl) {
            simpleScanIdEl.textContent = report.scan_id || 'SCN-DONE';
        }

        // Update Everyday 3-Question Cards
        const whatFoundEl = document.getElementById('everyday-what-found');
        const whyResultEl = document.getElementById('everyday-why-result');
        const whatToDoEl = document.getElementById('everyday-what-to-do');

        if (whatFoundEl) whatFoundEl.textContent = simple.whatFound;
        if (whyResultEl) whyResultEl.textContent = simple.whyResult;
        if (whatToDoEl) whatToDoEl.textContent = simple.whatToDo;

        // Populate Always-Visible Detailed Analysis & Positive Safety Findings
        const detailedListEl = document.getElementById('detailed-analysis-list');
        const positiveListEl = document.getElementById('positive-findings-list');
        const positiveTitleEl = document.getElementById('positive-findings-title');
        const expRiskPreview = report.explainable_risk || {};
        const rawIndicators = report.indicators || report.suspicious_indicators || [];
        const fDetails = report.forensic_details || {};
        const linksFound = report.links || report.inspected_links || [];

        if (detailedListEl) {
            detailedListEl.innerHTML = '';
            const items = [];
            if (modality === 'text') {
                items.push(`Identified Input: Text message (${report.char_count ?? 0} chars, ${report.word_count ?? 0} words) · Category: ${simple.contentCategory}.`);
                if (report.probabilities) {
                    items.push(`ML Classifier Breakdown: ${report.probabilities.legitimate}% Legitimate vs. ${report.probabilities.scam}% Scam.`);
                }
                items.push(`Suspicious Links: ${linksFound.length > 0 ? `${linksFound.length} link(s) extracted and quarantined for inspection` : '0 URLs or links detected'}.`);
            } else if (modality === 'image') {
                items.push(`Identified Asset: ${fDetails.format || 'Image'} (${fDetails.dimensions || 'N/A'}, ${fDetails.file_size_formatted || ''}) · Category: ${simple.contentCategory}.`);
                items.push(`Container & Manipulation: ${fDetails.trailing_data_detected ? `Trailing payload detected (${fDetails.trailing_bytes_count} bytes)` : 'EOF marker clean (0 trailing bytes)'}; ${fDetails.manipulation_status || 'Standard sensor consistency'}.`);
                items.push(`QR & Embedded Links: ${fDetails.qr_detected ? `${fDetails.qr_count || 1} QR code(s) decoded` : 'No QR codes detected'}; ${fDetails.embedded_urls_found || 0} embedded URL(s) found.`);
            } else if (modality === 'audio') {
                items.push(`Identified Asset: ${fDetails.format || 'Audio'} (${fDetails.duration_seconds ?? 0}s, ${fDetails.sample_rate ?? 0} Hz) · Category: ${simple.contentCategory}.`);
                items.push(`Acoustic Signal Evidence: Synthetic voice score ${Math.round((fDetails.synthetic_voice_probability || 0) * 100)}%, Shannon entropy ${fDetails.entropy ?? 'N/A'}/8.0.`);
            } else if (modality === 'video') {
                items.push(`Identified Asset: ${fDetails.container || fDetails.format || 'Video'} (${fDetails.file_size_formatted || ''}) · Category: ${simple.contentCategory}.`);
                items.push(`Container Evidence: ${fDetails.encoder_software ? `Encoder metadata: ${fDetails.encoder_software}` : 'No synthetic deepfake encoder tags found'}; Shannon entropy ${fDetails.entropy ?? 'N/A'}/8.0.`);
            }

            if (rawIndicators.length > 0) {
                const names = rawIndicators.map(i => (typeof i === 'string' ? i : `${i.name} (${i.severity || 'INFO'})`)).slice(0, 4).join(', ');
                items.push(`Indicators Found (${rawIndicators.length}): ${names}.`);
            } else {
                items.push('Suspicious Indicators: 0 malicious indicators, phishing lures, or tampering markers found.');
            }

            items.forEach(txt => {
                const li = document.createElement('li');
                li.textContent = txt;
                detailedListEl.appendChild(li);
            });
        }

        if (positiveListEl) {
            positiveListEl.innerHTML = '';
            const passedChecks = Array.isArray(expRiskPreview.checks_passed) ? expRiskPreview.checks_passed : [];
            if (positiveTitleEl) {
                positiveTitleEl.textContent = isThreat
                    ? 'Verified Clean Checks (Unaffected Vectors)'
                    : 'Positive Safety Findings (Verified Checks)';
            }
            if (passedChecks.length > 0) {
                passedChecks.forEach(c => {
                    const li = document.createElement('li');
                    li.textContent = c;
                    positiveListEl.appendChild(li);
                });
            } else {
                const li = document.createElement('li');
                li.textContent = 'No clean baseline checks passed without warnings.';
                positiveListEl.appendChild(li);
            }
        }

        // Show scanned image preview for image modality (using exact uploaded file)
        const imgPreview = document.getElementById('result-image-preview');
        const imgThumb = document.getElementById('result-image-thumb');
        const imgLabel = document.getElementById('result-image-label');
        if (imgPreview && imgThumb) {
            // Revoke any previous blob URL to avoid memory leaks
            if (imgThumb.src && imgThumb.src.startsWith('blob:')) {
                URL.revokeObjectURL(imgThumb.src);
                imgThumb.src = '';
            }
            const previewFile = uploadedFile || currentSelectedImage;
            if (modality === 'image' && previewFile) {
                const blobUrl = URL.createObjectURL(previewFile);
                imgThumb.src = blobUrl;
                imgThumb.alt = `Scanned: ${report.filename || previewFile.name}`;
                if (imgLabel) {
                    const displayFileName = report.filename || previewFile.name;
                    imgLabel.textContent = `${displayFileName} · ${formatBytes(previewFile.size)}`;
                }
                imgPreview.style.display = 'block';
            } else {
                imgPreview.style.display = 'none';
            }
        }

        // Modality Badge
        if (resultModalityBadge) {
            resultModalityBadge.textContent = modality.toUpperCase();
            resultModalityBadge.className = `modality-badge-indicator modality-badge-${modality}`;
        }

        // Scan Reference ID & Target Label
        if (scanIdText && report.scan_id) {
            scanIdText.textContent = report.scan_id;
        }
        if (targetAssetName) {
            const fname = report.filename || (modality === 'text' ? 'Message Payload' : `${modality} Asset`);
            targetAssetName.textContent = `Target: ${escapeHTML(fname)}`;
        }

        // Primary Banner
        if (isThreat) {
            primaryBanner.className = 'alert-banner alert-scam';
            bannerIcon.innerHTML = `
                <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2.2">
                    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                    <line x1="12" y1="9" x2="12" y2="13"/>
                    <line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
            `;
            bannerHeading.textContent = `🚨 Warning: Suspicious ${modality.toUpperCase()} Threat Detected`;
            bannerSubtext.textContent = `High probability of malicious deception, social engineering, or synthetic manipulation.`;
        } else {
            primaryBanner.className = 'alert-banner alert-legit';
            bannerIcon.innerHTML = `
                <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2.2">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    <polyline points="9 12 11 14 15 10"/>
                </svg>
            `;
            bannerHeading.textContent = `✔ Verified: Clean ${modality.toUpperCase()} Asset`;
            bannerSubtext.textContent = `No malicious indicators, quishing links, or synthetic signatures identified.`;
        }

        // Metrics Grid
        const score = report.risk_score ?? report.confidence ?? 0;
        const level = (report.risk_level || (isThreat ? 'HIGH' : 'LOW')).toUpperCase();

        if (resultClassification) {
            resultClassification.textContent = report.classification || report.threat_classification || (isThreat ? 'Threat' : 'Clean');
            resultClassification.className = `metric-highlight ${isThreat ? 'threat-text' : 'safe-text'}`;
        }
        if (resultThreatCategory) {
            resultThreatCategory.textContent = report.threat_category || (isThreat ? 'Suspicious Vector' : 'Clean / Benign');
        }
        if (resultConfidence) {
            resultConfidence.textContent = `${score}%`;
        }
        if (confidenceBar) {
            confidenceBar.style.width = `${Math.min(100, Math.max(5, score))}%`;
            confidenceBar.style.backgroundColor = isThreat ? 'var(--red-threat)' : 'var(--green-safe)';
        }
        if (resultRisk) {
            resultRisk.textContent = level;
            resultRisk.className = `risk-badge risk-${level.toLowerCase()}`;
        }

        // Recommended Action Protocol
        if (recommendedActionText && report.recommended_action) {
            recommendedActionText.textContent = report.recommended_action;
        }
        if (recommendedActionBox) {
            recommendedActionBox.className = `recommended-action-box action-risk-${level.toLowerCase()}`;
        }

        // Text Probability vs Media Technical Forensics
        if (modality === 'text' && report.probabilities) {
            if (probabilitySection) probabilitySection.classList.remove('hidden');
            const pLegit = report.probabilities.legitimate;
            const pScam = report.probabilities.scam;
            if (probRatioText) probRatioText.textContent = `Legitimate: ${pLegit}% | Scam: ${pScam}%`;
            if (probLegitBar) probLegitBar.style.width = `${pLegit}%`;
            if (probScamBar) probScamBar.style.width = `${pScam}%`;
        } else {
            if (probabilitySection) probabilitySection.classList.add('hidden');
        }

        // Render Separate Assessments for Image Modality (Requirement 9)
        const paymentReceiptSec = document.getElementById('payment-receipt-section');
        const aiImageSec = document.getElementById('ai-image-section');
        const imgAuthSec = document.getElementById('image-authenticity-section');

        // 1. Payment Receipt Fraud Analysis
        const rcData = report.payment_receipt_assessment || report.payment_receipt_analysis;
        if (paymentReceiptSec) {
            if (modality === 'image' && rcData && rcData.is_payment_receipt) {
                paymentReceiptSec.classList.remove('hidden');
                const fields = rcData.extracted_fields || {};
                const fraudDetected = rcData.receipt_fraud_detected;

                const badge = document.getElementById('receipt-fraud-badge');
                if (badge) {
                    badge.textContent = fraudDetected
                        ? `🚨 FABRICATED RECEIPT (${rcData.fraud_risk_score}%)`
                        : `✔ NO VISUAL TAMPERING (UNVERIFIED)`;
                    badge.className = fraudDetected ? 'flag-badge flag-alert' : 'flag-badge flag-info';
                }

                const platEl = document.getElementById('receipt-platform-val');
                if (platEl) platEl.textContent = rcData.platform || 'UPI / Bank Receipt';

                const amtEl = document.getElementById('receipt-amount-val');
                if (amtEl) amtEl.textContent = fields.amount || '—';

                const refEl = document.getElementById('receipt-ref-val');
                if (refEl) refEl.textContent = fields.upi_ref_no || fields.transaction_id || '—';

                const payeeEl = document.getElementById('receipt-payee-val');
                if (payeeEl) {
                    const name = fields.recipient_name || '';
                    const vpa = fields.recipient_vpa ? ` (${fields.recipient_vpa})` : '';
                    payeeEl.textContent = (name + vpa) || '—';
                }

                const indBox = document.getElementById('receipt-fraud-indicators-box');
                if (indBox) {
                    indBox.innerHTML = '';
                    const fInds = rcData.fraud_indicators || [];
                    if (fInds.length > 0) {
                        fInds.forEach(fi => {
                            const d = document.createElement('div');
                            d.style.cssText = 'background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.25); border-radius: 6px; padding: 8px 12px; margin-bottom: 6px; font-size: 0.8rem;';
                            d.innerHTML = `<strong style="color: var(--red-threat);">${escapeHTML(fi.name)}:</strong> <span style="color: var(--text-secondary);">${escapeHTML(fi.explanation || '')}</span>`;
                            indBox.appendChild(d);
                        });
                    }
                }
            } else {
                paymentReceiptSec.classList.add('hidden');
            }
        }

        // 2. AI-Generated Image Assessment
        const aiData = report.ai_image_assessment || report.ai_image_analysis;
        if (aiImageSec) {
            if (modality === 'image' && aiData) {
                aiImageSec.classList.remove('hidden');
                const aiBadge = document.getElementById('ai-image-badge');
                if (aiBadge) {
                    aiBadge.textContent = aiData.classification || 'Authentic Assessment';
                    aiBadge.className = (aiData.classification === 'Likely AI-generated') ? 'flag-badge flag-alert' : 'flag-badge flag-info';
                }
                const aiProbEl = document.getElementById('ai-prob-val');
                if (aiProbEl) aiProbEl.textContent = `${aiData.ai_probability || 0}%`;

                const realProbEl = document.getElementById('ai-real-prob-val');
                if (realProbEl) realProbEl.textContent = `${aiData.real_probability || 100}%`;

                const classEl = document.getElementById('ai-class-val');
                if (classEl) classEl.textContent = aiData.classification || 'Likely authentic';

                const manipEl = document.getElementById('ai-manip-val');
                if (manipEl) manipEl.textContent = aiData.manipulation_status || 'Standard Sensor Consistency';
            } else {
                aiImageSec.classList.add('hidden');
            }
        }

        // 3. Image Authenticity Assessment
        const imgAuthData = report.image_authenticity_assessment;
        if (imgAuthSec) {
            if (modality === 'image') {
                imgAuthSec.classList.remove('hidden');
                const f = report.forensic_details || {};
                const authBadge = document.getElementById('img-auth-badge');
                const hasStego = f.trailing_data_detected;
                if (authBadge) {
                    authBadge.textContent = hasStego ? '🚨 Payload Anomaly' : '✔ Container Verified';
                    authBadge.className = hasStego ? 'flag-badge flag-alert' : 'flag-badge flag-info';
                }
                const fmtEl = document.getElementById('img-format-val');
                if (fmtEl) fmtEl.textContent = `${f.format || 'Image'} (${f.dimensions || 'N/A'})`;

                const stegoEl = document.getElementById('img-stego-val');
                if (stegoEl) stegoEl.textContent = hasStego ? `Detected (${f.trailing_bytes_count} bytes)` : 'Zero trailing bytes (Clean)';

                const entEl = document.getElementById('img-entropy-val');
                if (entEl) entEl.textContent = `${f.entropy || 0} / 8.0`;

                const exifEl = document.getElementById('img-exif-val');
                if (exifEl) exifEl.textContent = f.has_exif ? `Present (${f.editing_software_detected || 'Camera standard'})` : 'No EXIF metadata';
            } else {
                imgAuthSec.classList.add('hidden');
            }
        }

        // Populate Technical Forensics Grid (for media or detailed scans)
        if (technicalForensicsGrid) {
            technicalForensicsGrid.innerHTML = '';
            const f = report.forensic_details || {};
            const metrics = [];

            if (f.format || f.container) metrics.push({ label: 'Format / Container', val: f.format || f.container });
            if (f.dimensions) metrics.push({ label: 'Dimensions', val: f.dimensions });
            if (f.duration_seconds !== undefined && f.duration_seconds !== null) metrics.push({ label: 'Duration', val: `${f.duration_seconds}s` });
            if (f.sample_rate) metrics.push({ label: 'Sample Rate', val: `${f.sample_rate} Hz` });
            if (f.entropy !== undefined) metrics.push({ label: 'Shannon Entropy', val: `${f.entropy} / 8.0` });
            if (f.encoder_software) metrics.push({ label: 'Encoder Tool', val: f.encoder_software });
            if (f.synthetic_voice_probability !== undefined) metrics.push({ label: 'Deepfake Probability', val: `${Math.round(f.synthetic_voice_probability * 100)}%` });
            if (f.file_size_formatted) metrics.push({ label: 'File Size', val: f.file_size_formatted });
            if (f.sha256) metrics.push({ label: 'SHA-256 Hash', val: `${f.sha256.substring(0, 16)}...` });

            if (metrics.length === 0) {
                metrics.push({ label: 'Payload Length', val: `${report.char_count || 0} chars` });
                metrics.push({ label: 'Word Count', val: `${report.word_count || 0} words` });
                metrics.push({ label: 'Quarantined Links', val: (report.links ? report.links.length : 0).toString() });
            }

            metrics.forEach(m => {
                const box = document.createElement('div');
                box.className = 'tech-metric-card';
                box.innerHTML = `
                    <span class="tech-metric-label">${escapeHTML(m.label)}</span>
                    <span class="tech-metric-val">${escapeHTML(m.val)}</span>
                `;
                technicalForensicsGrid.appendChild(box);
            });
        }

        // Render Forensic Indicators with Explainable Risk Signals & Rationales
        const expRisk = report.explainable_risk || {};
        const indicators = (expRisk.indicators_explained && expRisk.indicators_explained.length > 0)
            ? expRisk.indicators_explained
            : (report.indicators || report.suspicious_indicators || []);

        if (indicatorsList) {
            indicatorsList.innerHTML = '';
            if (indicators.length > 0) {
                indicators.forEach(ind => {
                    const card = document.createElement('div');
                    card.className = 'indicator-card';
                    const sev = (ind.severity || 'HIGH').toLowerCase();
                    const isWeak = ind.signal_type === 'WEAK_INFORMATIONAL' ||
                        sev === 'informational' ||
                        sev === 'low' ||
                        (ind.name && (ind.name.includes('Canva') || ind.name.includes('Photoshop') || ind.name.includes('Design Tool') || ind.name.includes('Exif')));

                    const signalBadge = isWeak
                        ? `<span class="signal-badge signal-weak">ℹ Informational Signal (Weak)</span>`
                        : `<span class="signal-badge signal-strong">🚨 Confirmed Threat Marker (Strong)</span>`;

                    let rationaleHtml = '';
                    if (ind.forensic_rationale) {
                        rationaleHtml = `
                            <div class="indicator-rationale">
                                <span class="indicator-rationale-title">Forensic Rationale</span>
                                <div>${escapeHTML(ind.forensic_rationale)}</div>
                            </div>
                        `;
                    }
                    let evidenceHtml = '';
                    if (ind.evidence) {
                        evidenceHtml = `
                            <div class="indicator-evidence-snippet">
                                <strong>Extracted Evidence:</strong> ${escapeHTML(typeof ind.evidence === 'object' ? JSON.stringify(ind.evidence) : ind.evidence)}
                            </div>
                        `;
                    }

                    card.innerHTML = `
                        <div class="indicator-header">
                            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                                <span class="indicator-name">${escapeHTML(ind.name || 'Threat Vector')}</span>
                                ${signalBadge}
                            </div>
                            <span class="severity-pill sev-${sev}">${escapeHTML(ind.severity || 'HIGH')}</span>
                        </div>
                        <p class="indicator-desc">${escapeHTML(ind.explanation || 'Anomaly flagged during forensic scan.')}</p>
                        ${evidenceHtml}
                        ${rationaleHtml}
                    `;
                    indicatorsList.appendChild(card);
                });
            } else {
                indicatorsList.innerHTML = `
                    <div class="no-indicators-box">
                        ✔ No malicious indicators, steganographic payloads, or social engineering patterns detected.
                    </div>
                `;
            }
        }

        // Render Forensic Scope & Verification Boundaries (Passed, Flagged, Unperformed)
        const checksPassedEl = document.getElementById('explainable-checks-passed');
        const checksFlaggedEl = document.getElementById('explainable-checks-flagged');
        const checksUnperfEl = document.getElementById('explainable-checks-unperformed');

        if (checksPassedEl) {
            checksPassedEl.innerHTML = '';
            const passed = expRisk.checks_passed || [
                "Payload integrity verification & SHA-256 fingerprinting",
                `${modality.toUpperCase()} syntax & structural validation`,
                "Baseline heuristic safety boundary check"
            ];
            passed.forEach(c => {
                const li = document.createElement('li');
                li.textContent = c;
                checksPassedEl.appendChild(li);
            });
        }
        if (checksFlaggedEl) {
            checksFlaggedEl.innerHTML = '';
            const flagged = expRisk.checks_flagged || [];
            if (flagged.length === 0) {
                const li = document.createElement('li');
                li.textContent = "None — Zero anomalous forensic flags raised";
                li.style.color = "var(--green-safe)";
                checksFlaggedEl.appendChild(li);
            } else {
                flagged.forEach(c => {
                    const li = document.createElement('li');
                    li.textContent = c;
                    checksFlaggedEl.appendChild(li);
                });
            }
        }
        if (checksUnperfEl) {
            checksUnperfEl.innerHTML = '';
            const unperformed = expRisk.checks_not_performed || [
                "Dynamic payload execution in live sandbox (restricted by policy)",
                "Active web crawling of quarantined link destinations"
            ];
            unperformed.forEach(c => {
                const li = document.createElement('li');
                li.textContent = c;
                checksUnperfEl.appendChild(li);
            });
        }

        // Render Safe Link Inspector: Extracted & Quarantined Hyperlinks
        if (linksSection && linksContainer) {
            linksContainer.innerHTML = '';
            const links = report.inspected_links || report.links || [];
            if (links.length > 0) {
                linksSection.classList.remove('hidden');
                links.forEach(l => {
                    const card = document.createElement('div');
                    card.className = 'safe-link-card';

                    const flags = [];
                    if (l.is_shortener) flags.push(`<span class="flag-badge flag-alert">Shortener</span>`);
                    if (l.brand_spoofing) flags.push(`<span class="flag-badge flag-alert">Brand Spoofing</span>`);
                    if (l.has_suspicious_tld) flags.push(`<span class="flag-badge flag-alert">Suspicious TLD (${escapeHTML(l.tld || '')})</span>`);
                    if (l.is_ip_address) flags.push(`<span class="flag-badge flag-alert">Direct IP Target</span>`);
                    if (l.is_obfuscated) flags.push(`<span class="flag-badge flag-alert">Obfuscated URL</span>`);
                    if (l.is_ssrf_risk) flags.push(`<span class="flag-badge flag-alert">SSRF Loopback/Internal Prohibited</span>`);

                    const category = l.category || 'STANDARD_UNVERIFIED';
                    let catPill = `<span class="flag-badge flag-info">${escapeHTML(category)}</span>`;
                    if (category === 'CONFIRMED_THREAT_LURE') {
                        catPill = `<span class="flag-badge flag-alert" style="background:#fee2e2; color:#b91c1c;">Confirmed Threat Lure</span>`;
                    } else if (category === 'SUSPICIOUS_INDICATOR') {
                        catPill = `<span class="flag-badge flag-warn" style="background:#fef3c7; color:#92400e;">Suspicious Indicator</span>`;
                    } else if (category === 'OFFICIAL_REPUTABLE') {
                        catPill = `<span class="flag-badge flag-safe" style="background:#dcfce7; color:#15803d;">Reputable Domain</span>`;
                    }

                    const reasons = (l.reasons && l.reasons.length > 0) ? l.reasons.join(' · ') : (l.explanation || 'URL extracted and defanged.');
                    const defangedText = l.defanged || l.url || '';

                    card.innerHTML = `
                        <div class="safe-link-header">
                            <div class="safe-link-defanged">${escapeHTML(defangedText)}</div>
                            <div class="safe-link-badges">
                                ${catPill}
                                ${flags.join(' ')}
                            </div>
                        </div>
                        <div style="font-size:0.75rem; color:var(--text-muted); font-family:var(--font-mono);">
                            Domain: <strong>${escapeHTML(l.domain || 'Unknown')}</strong> ${l.ip_resolved ? `· Resolved IP: ${escapeHTML(l.ip_resolved)}` : ''}
                        </div>
                        <p class="safe-link-explanation">${escapeHTML(reasons)}</p>
                        ${l.unverified_warning ? `<div style="font-size:0.72rem; color:#b45309;">⚠ ${escapeHTML(l.unverified_warning)}</div>` : ''}
                        <div class="safe-link-actions">
                            <span style="font-size:0.72rem; color:var(--text-muted);">🔒 Link quarantined (never executed)</span>
                            <button type="button" class="btn-table-action btn-copy-defanged" data-url="${escapeHTML(defangedText)}" style="padding:2px 8px; font-size:0.74rem;">
                                📋 Copy Defanged URL
                            </button>
                        </div>
                    `;

                    const copyBtn = card.querySelector('.btn-copy-defanged');
                    if (copyBtn) {
                        copyBtn.addEventListener('click', async () => {
                            try {
                                await navigator.clipboard.writeText(defangedText);
                                copyBtn.textContent = '✓ Copied';
                                setTimeout(() => { copyBtn.textContent = '📋 Copy Defanged URL'; }, 2000);
                            } catch (e) {
                                prompt('Copy Defanged URL:', defangedText);
                            }
                        });
                    }

                    linksContainer.appendChild(card);
                });
            } else {
                linksSection.classList.add('hidden');
            }
        }

        // Render Explainability Reasons
        if (reasonsList) {
            reasonsList.innerHTML = '';
            let reasons = report.why_flagged || report.reasons || report.detection_reasons || [];
            if (typeof reasons === 'string') reasons = [reasons];
            if (reasons.length > 0) {
                reasons.forEach(r => {
                    const li = document.createElement('li');
                    li.textContent = r;
                    reasonsList.appendChild(li);
                });
            }
        }

        // Render SecureSync Trust Passport & Evidence Record
        const passport = report.trust_passport || {};
        const passportSection = document.getElementById('trust-passport-section');
        const passportIdEl = document.getElementById('passport-id-val');
        const passportFilenameEl = document.getElementById('passport-filename-val');
        const passportFormatEl = document.getElementById('passport-format-val');
        const passportTimestampEl = document.getElementById('passport-timestamp-val');
        const passportSha256El = document.getElementById('passport-sha256-val');
        const passportSigEl = document.getElementById('passport-sig-val');
        const passportVerifyLink = document.getElementById('btn-verify-passport-link');
        const passportChecksPerf = document.getElementById('passport-checks-performed');
        const passportChecksNot = document.getElementById('passport-checks-not-performed');

        if (passportSection) {
            const assetInfo = passport.asset_identification || {};
            const cryptoInfo = passport.cryptographic_verification || {};
            const sig = cryptoInfo.digital_signature || '';
            const scanRef = report.scan_id || passport.scan_id || 'SCN-PENDING';
            const sha = assetInfo.sha256_fingerprint || report.file_hash || (report.forensic_details && report.forensic_details.sha256) || '—';

            if (passportIdEl) passportIdEl.textContent = passport.passport_id || `TP-${scanRef}`;
            if (passportFilenameEl) passportFilenameEl.textContent = assetInfo.filename || report.filename || (modality === 'text' ? 'Message Payload' : `${modality} File`);
            if (passportFormatEl) passportFormatEl.textContent = `${assetInfo.file_type || modality.toUpperCase()} · ${assetInfo.file_size_formatted || 'In-Memory Stream'}`;
            if (passportTimestampEl) passportTimestampEl.textContent = passport.issued_at || new Date().toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
            if (passportSha256El) passportSha256El.textContent = sha;
            if (passportSigEl) passportSigEl.textContent = sig || 'Generated Server-Side on Finalization';

            if (passportVerifyLink) {
                if (scanRef && sig) {
                    passportVerifyLink.href = `/verify?scan_id=${encodeURIComponent(scanRef)}&sig=${encodeURIComponent(sig)}`;
                    passportVerifyLink.style.display = 'inline-flex';
                } else if (scanRef) {
                    passportVerifyLink.href = `/verify?scan_id=${encodeURIComponent(scanRef)}`;
                    passportVerifyLink.style.display = 'inline-flex';
                }
            }

            if (passportChecksPerf) {
                passportChecksPerf.innerHTML = '';
                const checks = passport.checks_performed || [
                    "Payload integrity verification & SHA-256 fingerprinting",
                    `${modality.toUpperCase()} forensic rule & statistical model execution`,
                    "Heuristic threat indicator and structural boundary inspection"
                ];
                checks.forEach(c => {
                    const li = document.createElement('li');
                    li.textContent = c;
                    passportChecksPerf.appendChild(li);
                });
            }

            if (passportChecksNot) {
                passportChecksNot.innerHTML = '';
                const notChecks = passport.checks_not_performed || [
                    "Dynamic payload detonation or execution in live target sandbox",
                    "Active web crawling of quarantined link destinations"
                ];
                notChecks.forEach(c => {
                    const li = document.createElement('li');
                    li.textContent = c;
                    passportChecksNot.appendChild(li);
                });
            }
        }

        // Render Evidence Timeline (Chronological Milestones)
        const timelineList = document.getElementById('evidence-timeline-list');
        const timelineSteps = report.evidence_timeline || (typeof buildClientTimeline === 'function' ? buildClientTimeline(report) : []);
        if (timelineList) {
            timelineList.innerHTML = '';
            if (Array.isArray(timelineSteps) && timelineSteps.length > 0) {
                timelineSteps.forEach((step, idx) => {
                    const stepEl = document.createElement('div');
                    stepEl.className = 'timeline-step';
                    const phase = step.phase || step.title || step.stage || `Milestone ${idx + 1}`;
                    const detail = step.detail || step.description || '';
                    const time = step.time || step.timestamp || '';
                    const status = step.status || 'COMPLETED';
                    const statusColor = step.status_color || (status === 'FLAGGED' ? '#b91c1c' : '#15803d');
                    stepEl.innerHTML = `
                        <div class="timeline-step-head">
                            <div style="display: flex; align-items: center; gap: 8px;">
                                <span class="timeline-step-phase">${idx + 1}. ${escapeHTML(phase)}</span>
                                <span style="font-size: 0.68rem; font-weight: 700; color: ${statusColor}; background: var(--bg-surface); padding: 1px 6px; border-radius: 4px; border: 1px solid var(--border-color);">${escapeHTML(status)}</span>
                            </div>
                            ${time ? `<span class="timeline-step-time">${escapeHTML(time)}</span>` : ''}
                        </div>
                        <div class="timeline-step-detail">${escapeHTML(detail)}</div>
                    `;
                    timelineList.appendChild(stepEl);
                });
            } else {
                timelineList.innerHTML = `
                    <div style="font-size: 0.82rem; color: var(--text-muted); padding: 6px 0;">
                        No timeline records generated for this scan session.
                    </div>
                `;
            }
        }
    }

    // -------------------------------------------------------------------------
    // 7. Action Bar: Download PDF & Export JSON
    // -------------------------------------------------------------------------
    if (btnDownloadPdf) {
        btnDownloadPdf.addEventListener('click', () => {
            if (!lastAnalysisReport || !lastAnalysisReport.scan_id) {
                alert('No active scan report to download.');
                return;
            }
            window.location.href = `/api/scan/${encodeURIComponent(lastAnalysisReport.scan_id)}/pdf`;
        });
    }

    if (btnExportJson) {
        btnExportJson.addEventListener('click', () => {
            if (!lastAnalysisReport) {
                alert('No scan findings available to export.');
                return;
            }
            const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(lastAnalysisReport, null, 2));
            const dl = document.createElement('a');
            dl.setAttribute("href", dataStr);
            dl.setAttribute("download", `securesync_${lastAnalysisReport.scan_id || 'report'}.json`);
            document.body.appendChild(dl);
            dl.click();
            dl.remove();
        });
    }

    if (btnCopyScanId) {
        btnCopyScanId.addEventListener('click', async () => {
            if (scanIdText && scanIdText.textContent && scanIdText.textContent !== 'SCN-STANDBY') {
                try {
                    await navigator.clipboard.writeText(scanIdText.textContent);
                    const orig = btnCopyScanId.textContent;
                    btnCopyScanId.textContent = '✓';
                    setTimeout(() => { btnCopyScanId.textContent = orig; }, 2000);
                } catch (e) {
                    prompt('Copy Scan ID:', scanIdText.textContent);
                }
            }
        });
    }

    const btnCopySha256 = document.getElementById('btn-copy-sha256');
    if (btnCopySha256) {
        btnCopySha256.addEventListener('click', async () => {
            const shaEl = document.getElementById('passport-sha256-val');
            if (shaEl && shaEl.textContent && shaEl.textContent !== '--') {
                try {
                    await navigator.clipboard.writeText(shaEl.textContent.trim());
                    const orig = btnCopySha256.textContent;
                    btnCopySha256.textContent = '✓ Copied';
                    setTimeout(() => { btnCopySha256.textContent = orig; }, 2000);
                } catch (e) {
                    prompt('Copy SHA-256:', shaEl.textContent.trim());
                }
            }
        });
    }

    // -------------------------------------------------------------------------
    // 8. Bulk Chat Analysis
    // -------------------------------------------------------------------------
    const btnLoadDemoChat = document.getElementById('btn-load-demo-chat');
    const bulkResultsPanel = document.getElementById('bulk-results-panel');
    const bulkTableBody = document.getElementById('bulk-table-body');
    const bulkTotalEl = document.getElementById('bulk-total');
    const bulkScamsEl = document.getElementById('bulk-scams');
    const bulkLegitEl = document.getElementById('bulk-legit');
    const bulkThreatLevelEl = document.getElementById('bulk-threat-level');
    const countAllEl = document.getElementById('count-all');
    const countScamEl = document.getElementById('count-scam');
    const countLegitEl = document.getElementById('count-legit');
    const btnExportBulkResults = document.getElementById('btn-export-bulk-results');
    const filterBtns = document.querySelectorAll('.filter-btn');

    let currentBatchResults = [];

    if (btnLoadDemoChat) {
        btnLoadDemoChat.addEventListener('click', () => {
            const demoChat = `[15/09/2026, 09:15:22] John: Good morning! Are you heading to the lab today?
[15/09/2026, 09:18:40] Alex: Yes, don't forget your laptop.
[15/09/2026, 10:45:11] Unknown Contact (+1 555-019-8821): URGENT: Your Chase checking account is locked. Verify immediately at http://bit.ly/chase-lock or card will be blocked.
[15/09/2026, 12:05:49] Unknown Contact (+1 555-014-7722): CONGRATULATIONS! You have been selected as the winner of $50,000 Walmart voucher. Claim at http://win-walmart.com!
[15/09/2026, 14:02:33] Unknown Contact (+1 555-019-3329): Hi Mom, my phone fell in the water. I urgently need $450 to pay for car towing. Can you send via Zelle right now?
[15/09/2026, 15:30:12] Sarah: Meeting at 3pm today.`;
            const blob = new Blob([demoChat], { type: 'text/plain' });
            const file = new File([blob], 'demo_chat_transcript.txt', { type: 'text/plain' });
            processUploadedFile(file);
        });
    }

    async function processUploadedFile(file) {
        if (!file) return;
        if (file.size > MAX_FILE_SIZE_BYTES) {
            showScanError(`Document file exceeds maximum permitted size of 100 MB (${formatBytes(file.size)}). Please choose a file up to 100 MB.`, 'validation');
            return;
        }

        try {
            const res = await uploadFileWithProgress(
                '/api/scan-file',
                file,
                "Uploading document transcript...",
                "Ingesting chat transcript & batch scanning entries..."
            );
            const data = res.data;
            if (data && data.status === 'success') {
                currentBatchResults = data.results || [];
                renderBulkResults(data);
                if (data.updated_stats) updateStatsUI(data.updated_stats);
            } else {
                const errCategory = res.status === 429 ? 'quota' : (res.status === 400 || res.status === 413 ? 'validation' : 'error');
                showScanError(data?.message || 'Failed to parse file.', errCategory);
            }
        } catch (err) {
            console.error('File scan failed:', err);
            showScanError(err.message || 'Network error while processing file.', 'error');
        } finally {
            setLoading(false);
        }
    }


    function renderBulkResults(data) {
        if (!bulkResultsPanel) return;
        bulkResultsPanel.classList.remove('hidden');

        const total = data.total_processed || 0;
        const scams = data.scams_detected || 0;
        const legit = data.legitimate_verified || 0;
        const threatPct = total > 0 ? Math.round((scams / total) * 100) : 0;

        if (bulkTotalEl) bulkTotalEl.textContent = total;
        if (bulkScamsEl) bulkScamsEl.textContent = scams;
        if (bulkLegitEl) bulkLegitEl.textContent = legit;
        if (bulkThreatLevelEl) bulkThreatLevelEl.textContent = `${threatPct}%`;

        if (countAllEl) countAllEl.textContent = total;
        if (countScamEl) countScamEl.textContent = scams;
        if (countLegitEl) countLegitEl.textContent = legit;

        renderFilteredTable('all');
    }

    function renderFilteredTable(filter) {
        if (!bulkTableBody) return;
        bulkTableBody.innerHTML = '';

        const filtered = currentBatchResults.filter(item => {
            if (filter === 'scam') return item.is_scam;
            if (filter === 'legit') return !item.is_scam;
            return true;
        });

        if (filtered.length === 0) {
            bulkTableBody.innerHTML = `<tr><td colspan="5" style="text-align:center; padding: 20px; color: var(--text-muted);">No records match filter.</td></tr>`;
            return;
        }

        filtered.forEach(msg => {
            const tr = document.createElement('tr');
            const badgeClass = msg.is_scam ? 'status-badge-scam' : 'status-badge-legit';
            const badgeIcon = msg.is_scam ? '🚨' : '✔';

            tr.innerHTML = `
                <td><span class="status-badge ${badgeClass}">${badgeIcon} ${escapeHTML(msg.classification)}</span></td>
                <td><strong>${escapeHTML(msg.sender)}</strong><br><small style="color:var(--text-muted); font-family:var(--font-mono);">${escapeHTML(msg.timestamp || 'Direct')}</small></td>
                <td style="max-width: 320px; word-break: break-word;"><span style="font-size:0.82rem;">${escapeHTML(msg.safe_display_text || msg.text)}</span></td>
                <td><span class="risk-badge risk-${(msg.risk_level || 'low').toLowerCase()}">${escapeHTML(msg.risk_level)}</span><br><small style="font-family:var(--font-mono); color:var(--text-secondary);">${msg.confidence}%</small></td>
                <td>${msg.indicators && msg.indicators.length > 0 ? msg.indicators.map(i => `<span class="severity-pill sev-${(i.severity || 'high').toLowerCase()}">${escapeHTML(i.name)}</span>`).join(' ') : '<span style="color:var(--text-muted); font-size:0.75rem;">None</span>'}</td>
            `;
            bulkTableBody.appendChild(tr);
        });
    }

    filterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            filterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            renderFilteredTable(btn.getAttribute('data-filter'));
        });
    });

    if (btnExportBulkResults) {
        btnExportBulkResults.addEventListener('click', () => {
            if (!currentBatchResults.length) return;
            const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(currentBatchResults, null, 2));
            const dl = document.createElement('a');
            dl.setAttribute("href", dataStr);
            dl.setAttribute("download", `securesync_batch_findings_${Date.now()}.json`);
            document.body.appendChild(dl);
            dl.click();
            dl.remove();
        });
    }

    // -------------------------------------------------------------------------
    // 9. Scan History Modal with Modality Filtering & Direct PDF Downloads
    // -------------------------------------------------------------------------
    const historyModal = document.getElementById('history-modal');
    const btnOpenHistory = document.getElementById('btn-open-history');
    const btnCloseHistory = document.getElementById('btn-close-history');
    const historyLoading = document.getElementById('history-loading');
    const historyTableBody = document.getElementById('history-table-body');
    const historyModBtns = document.querySelectorAll('.history-mod-btn');
    const historySearchInput = document.getElementById('history-search-input');

    let cachedHistoryItems = [];
    let currentHistoryModFilter = 'all';

    function setupHistoryModal() {
        if (btnOpenHistory && historyModal) {
            btnOpenHistory.addEventListener('click', () => {
                historyModal.classList.remove('hidden');
                loadHistoryData();
            });
        }

        if (btnCloseHistory && historyModal) {
            btnCloseHistory.addEventListener('click', () => historyModal.classList.add('hidden'));
            historyModal.addEventListener('click', (e) => {
                if (e.target === historyModal) historyModal.classList.add('hidden');
            });
        }

        historyModBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                historyModBtns.forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                currentHistoryModFilter = btn.getAttribute('data-mod');
                renderFilteredHistory();
            });
        });

        if (historySearchInput) {
            historySearchInput.addEventListener('input', () => renderFilteredHistory());
        }
    }

    async function loadHistoryData() {
        if (!historyLoading || !historyTableBody) return;
        historyLoading.classList.remove('hidden');
        historyTableBody.innerHTML = '';

        try {
            const res = await fetch('/api/history');
            if (res.status === 401) { window.location.href = '/login'; return; }
            const data = await res.json();
            if (data.status === 'success' && Array.isArray(data.history)) {
                cachedHistoryItems = data.history;
                renderFilteredHistory();
            } else {
                historyTableBody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:var(--text-muted);">No scan logs found.</td></tr>`;
            }
        } catch (err) {
            console.error('History fetch error:', err);
            historyTableBody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:var(--red-threat);">Failed to load history from database.</td></tr>`;
        } finally {
            historyLoading.classList.add('hidden');
        }
    }

    function renderFilteredHistory() {
        if (!historyTableBody) return;
        historyTableBody.innerHTML = '';

        const searchTerm = historySearchInput ? historySearchInput.value.toLowerCase().trim() : '';

        const filtered = cachedHistoryItems.filter(item => {
            const mod = (item.modality || 'text').toLowerCase();
            const matchesMod = (currentHistoryModFilter === 'all') || (mod === currentHistoryModFilter);
            if (!matchesMod) return false;

            if (searchTerm) {
                const scanId = (item.scan_id || '').toLowerCase();
                const text = (item.submitted_message || item.message_preview || '').toLowerCase();
                const classification = (item.threat_classification || item.classification || '').toLowerCase();
                return scanId.includes(searchTerm) || text.includes(searchTerm) || classification.includes(searchTerm);
            }
            return true;
        });

        if (filtered.length === 0) {
            historyTableBody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:24px; color:var(--text-muted);">No scans matching filter.</td></tr>`;
            return;
        }

        filtered.forEach(h => {
            const tr = document.createElement('tr');
            const mod = (h.modality || 'text').toLowerCase();
            const isThreat = (h.risk_level === 'CRITICAL' || h.risk_level === 'HIGH' || (h.classification || '').toLowerCase().includes('scam'));
            const badgeClass = isThreat ? 'status-badge-scam' : 'status-badge-legit';

            tr.innerHTML = `
                <td><small style="font-family:var(--font-mono); color:var(--text-muted);">${escapeHTML(h.date || h.created_at || '')}</small></td>
                <td><span class="modality-badge-indicator modality-badge-${mod}">${escapeHTML(mod.toUpperCase())}</span></td>
                <td><code style="color:var(--cyan); font-size:0.8rem;">${escapeHTML(h.scan_id)}</code></td>
                <td><span class="risk-badge risk-${(h.risk_level || 'low').toLowerCase()}">${escapeHTML(h.risk_level || 'LOW')}</span></td>
                <td><span style="font-family:var(--font-mono); color:var(--text-primary); font-weight:700;">${h.risk_score ?? h.confidence}%</span></td>
                <td><span class="status-badge ${badgeClass}">${escapeHTML(h.classification || h.threat_classification)}</span></td>
                <td style="max-width:200px; word-break:break-word;"><span style="font-size:0.82rem;">${escapeHTML(h.message_preview || h.submitted_message || '')}</span></td>
                <td style="white-space: nowrap;">
                    <button type="button" class="btn-history-details btn-table-action" data-scan-id="${escapeHTML(h.scan_id)}" style="margin-right: 4px;">
                        View
                    </button>
                    <a href="/api/scan/${encodeURIComponent(h.scan_id)}/pdf" class="btn-table-action" style="text-decoration:none; padding: 4px 8px; margin-right: 4px;" title="Download PDF Report">
                        📥 PDF
                    </a>
                    <button type="button" class="btn-table-action btn-delete-history-scan" data-scan-id="${escapeHTML(h.scan_id)}" style="color:var(--red-threat); border-color:var(--red-border);" title="Permanently delete scan record">
                        🗑️
                    </button>
                </td>
            `;

            const btnDetails = tr.querySelector('.btn-history-details');
            if (btnDetails) {
                btnDetails.addEventListener('click', (e) => {
                    e.stopPropagation();
                    openScanDetails(h.scan_id);
                });
            }

            const btnDeleteScan = tr.querySelector('.btn-delete-history-scan');
            if (btnDeleteScan) {
                btnDeleteScan.addEventListener('click', async (e) => {
                    e.stopPropagation();
                    if (!confirm(`Permanently delete scan ${h.scan_id}? This action cannot be undone.`)) return;
                    btnDeleteScan.disabled = true;
                    btnDeleteScan.textContent = '...';
                    try {
                        const res = await fetch(`/api/scan/${encodeURIComponent(h.scan_id)}`, {
                            method: 'DELETE',
                            headers: { 'X-CSRF-Token': getCsrfToken() }
                        });
                        const resData = await res.json();
                        if (res.ok && resData.status === 'success') {
                            cachedHistoryItems = cachedHistoryItems.filter(item => item.scan_id !== h.scan_id);
                            renderFilteredHistory();
                        } else {
                            alert(resData.message || 'Failed to delete scan record.');
                            btnDeleteScan.disabled = false;
                            btnDeleteScan.textContent = '🗑️';
                        }
                    } catch (err) {
                        alert('Network error while deleting scan.');
                        btnDeleteScan.disabled = false;
                        btnDeleteScan.textContent = '🗑️';
                    }
                });
            }
            historyTableBody.appendChild(tr);
        });
    }

    // -------------------------------------------------------------------------
    // 10. Scan Detail Modal
    // -------------------------------------------------------------------------
    const scanDetailModal = document.getElementById('scan-detail-modal');
    const btnCloseScanDetail = document.getElementById('btn-close-scan-detail');
    const btnPrintScanDetail = document.getElementById('btn-print-scan-detail');
    const scanDetailBody = document.getElementById('scan-detail-body');
    const modalScanIdTitle = document.getElementById('modal-scan-id-title');

    if (btnCloseScanDetail && scanDetailModal) {
        btnCloseScanDetail.addEventListener('click', () => scanDetailModal.classList.add('hidden'));
        scanDetailModal.addEventListener('click', (e) => {
            if (e.target === scanDetailModal) scanDetailModal.classList.add('hidden');
        });
    }

    if (btnPrintScanDetail) {
        btnPrintScanDetail.addEventListener('click', () => {
            window.print();
        });
    }

    async function openScanDetails(scanId) {
        if (!scanDetailModal || !scanDetailBody) return;
        scanDetailModal.classList.remove('hidden');
        scanDetailBody.innerHTML = `
            <div class="state-container" style="padding: 40px 20px; text-align: center;">
                <div class="radar-spinner" style="margin: 0 auto 16px;"></div>
                <p class="loading-text" style="color: var(--text-muted); font-size: 0.9rem;">Retrieving forensic intelligence audit for ${escapeHTML(scanId)}...</p>
            </div>
        `;
        if (modalScanIdTitle) modalScanIdTitle.textContent = `Report: ${scanId}`;

        try {
            const res = await fetch(`/api/scan/${encodeURIComponent(scanId)}`);
            if (res.status === 401) { window.location.href = '/login'; return; }
            const data = await res.json();
            if (data.status === 'success' && data.scan) {
                renderScanDetailReport(data.scan);
            } else {
                scanDetailBody.innerHTML = `<p style="color:var(--red-threat); text-align:center; padding:20px;">${escapeHTML(data.message || 'Report not found.')}</p>`;
            }
        } catch (err) {
            console.error('Failed to load scan report:', err);
            scanDetailBody.innerHTML = `<p style="color:var(--red-threat); text-align:center; padding:20px;">Network error loading forensic report.</p>`;
        }
    }

    function buildClientTimeline(s) {
        const timeline = [];
        const mod = (s.modality || 'text').toLowerCase();
        const time = s.created_at || s.timestamp || '';
        const tech = s.technical_details || {};
        const indicators = s.suspicious_indicators || s.indicators || [];
        const reasons = s.detection_reasons || s.reasons || [];
        const links = s.links || [];
        const fileName = s.file_name || tech.file_name || '';

        // 1. Submission
        let submitDesc = 'Text payload submitted for forensic inspection';
        if (mod !== 'text') {
            submitDesc = fileName ? `${mod.toUpperCase()} asset received: ${fileName}` : `${mod.toUpperCase()} binary asset received`;
        }
        timeline.push({ phase: 'Submission Received', detail: submitDesc, time: time });

        // 2. Validation / Integrity
        if (mod !== 'text') {
            const fmt = tech.format || tech.container || 'Validated Container';
            const sha = tech.sha256 || s.file_hash || '';
            const hashNote = sha ? ` · SHA-256 verified (${sha.substring(0, 12)}…)` : '';
            timeline.push({ phase: 'Integrity Verification', detail: `Format verified: ${fmt}${hashNote}`, time: '' });

            const metaParts = [];
            if (tech.dimensions) metaParts.push(`Dimensions: ${tech.dimensions}`);
            if (tech.duration_seconds != null) metaParts.push(`Duration: ${tech.duration_seconds}s`);
            if (tech.sample_rate) metaParts.push(`Sample Rate: ${tech.sample_rate} Hz`);
            if (tech.file_size_formatted) metaParts.push(`Size: ${tech.file_size_formatted}`);
            if (tech.entropy != null) metaParts.push(`Entropy: ${tech.entropy}/8.0`);
            if (tech.encoder_software) metaParts.push(`Encoder: ${tech.encoder_software}`);
            if (metaParts.length > 0) {
                timeline.push({ phase: 'Metadata Extraction', detail: metaParts.join(' · '), time: '' });
            }
        } else {
            const msg = s.submitted_message || '';
            const parts = [`${msg.length} characters`, `${msg.trim() ? msg.trim().split(/\s+/).length : 0} words`];
            if (links.length > 0) parts.push(`${links.length} embedded URL(s)`);
            timeline.push({ phase: 'Payload Parsing', detail: parts.join(' · '), time: '' });
        }

        // 3. Engine Invocation
        let engineDesc = 'Dual NLP Threat Classifier + Heuristic Heuristics executed';
        if (mod === 'image') engineDesc = 'Image forensic pipeline: QR decode, steganography check, metadata audit, entropy profiling';
        else if (mod === 'audio') engineDesc = 'Audio forensic pipeline: spectral analysis, voice synthesis detection, frequency analysis';
        else if (mod === 'video') engineDesc = 'Video forensic pipeline: container inspection, deepfake synthesis scan, A/V synchronization';
        timeline.push({ phase: 'Forensic Engine Analysis', detail: engineDesc, time: '' });

        // 4. Heuristic & Vector Analysis Complete
        const indCount = Array.isArray(indicators) ? indicators.length : 0;
        const reasonCount = Array.isArray(reasons) ? reasons.length : 0;
        if (indCount > 0 || reasonCount > 0) {
            const parts = [];
            if (indCount > 0) parts.push(`${indCount} threat indicator(s) identified`);
            if (reasonCount > 0) parts.push(`${reasonCount} detection reason(s) logged`);
            timeline.push({ phase: 'Analysis Complete', detail: parts.join(' · '), time: '' });
        } else {
            timeline.push({ phase: 'Analysis Complete', detail: 'No malicious signatures or anomalies detected', time: '' });
        }

        // 5. Classification
        const riskLevel = (s.risk_level || 'LOW').toUpperCase();
        const score = s.risk_score ?? s.confidence ?? 0;
        const verdict = s.threat_classification || s.classification || 'Clean Asset';
        timeline.push({ phase: 'Classification Issued', detail: `${verdict} · Risk: ${riskLevel} (${score}/100)`, time: '' });

        return timeline;
    }

    function renderScanDetailReport(s) {
        const riskLevel = (s.risk_level || 'LOW').toUpperCase();
        const score = s.risk_score ?? s.confidence ?? 0;
        const verdict = s.threat_classification || s.classification || 'Clean';
        const isThreat = (riskLevel === 'CRITICAL' || riskLevel === 'HIGH' || verdict.toLowerCase().includes('scam') || verdict.toLowerCase().includes('threat'));
        const isWarn = (riskLevel === 'MEDIUM');
        const cardClass = isThreat ? 'threat' : (isWarn ? 'warning' : 'clean');
        const badgeClass = isThreat ? 'status-badge-scam' : 'status-badge-legit';
        const mod = (s.modality || 'text').toUpperCase();
        const tech = s.technical_details || {};
        const indicators = s.suspicious_indicators || s.indicators || [];
        const reasons = s.detection_reasons || s.reasons || [];
        const links = s.links || [];

        // Concise assessment summary based strictly on actual findings
        let assessmentSummary = `This <strong>${escapeHTML(mod)}</strong> asset has been evaluated as <strong>${escapeHTML(verdict)}</strong> with a computed risk score of <strong>${score}/100</strong> (${escapeHTML(riskLevel)} risk).`;
        if (isThreat) {
            assessmentSummary += ` The forensic engine flagged suspicious indicators consistent with <strong>${escapeHTML(s.threat_category || 'Identified Threat')}</strong>. Immediate containment and escalation are recommended.`;
        } else {
            assessmentSummary += ` No malicious heuristic patterns, steganographic anomalies, or fraudulent cues were detected. The asset satisfies baseline integrity requirements.`;
        }

        // Timeline
        const timelineSteps = buildClientTimeline(s);
        const timelineHtml = timelineSteps.map((step, idx) => `
            <div class="timeline-step">
                <div class="timeline-step-head">
                    <span class="timeline-step-phase">${idx + 1}. ${escapeHTML(step.phase)}</span>
                    ${step.time ? `<span class="timeline-step-time">${escapeHTML(step.time)}</span>` : ''}
                </div>
                <div class="timeline-step-detail">${escapeHTML(step.detail)}</div>
            </div>
        `).join('');

        // Indicators
        let indListHtml = '';
        if (Array.isArray(indicators) && indicators.length > 0) {
            indListHtml = `
                <div style="display:flex; flex-direction:column; gap:8px;">
                    ${indicators.map(ind => `
                        <div class="indicator-card" style="margin:0;">
                            <div class="indicator-header">
                                <span class="indicator-name">${escapeHTML(ind.name || 'Threat Vector')}</span>
                                <span class="severity-pill sev-${(ind.severity || 'high').toLowerCase()}">${escapeHTML(ind.severity || 'HIGH')}</span>
                            </div>
                            <p class="indicator-desc">${escapeHTML(ind.explanation || 'No supplementary detail provided.')}</p>
                        </div>
                    `).join('')}
                </div>
            `;
        } else {
            indListHtml = `
                <div style="background:var(--green-bg); border:1px solid var(--green-border); border-radius:var(--radius-sm); padding:12px 16px; color:var(--green-safe); font-size:0.86rem; display:flex; align-items:center; gap:8px;">
                    <span>✔</span>
                    <span><strong>No threat indicators detected.</strong> The asset conforms to standard defensive criteria with zero anomaly flags.</span>
                </div>
            `;
        }

        // Detection reasons
        let reasonsHtml = '';
        if (Array.isArray(reasons) && reasons.length > 0) {
            reasonsHtml = reasons.map(r => `<li>${escapeHTML(r)}</li>`).join('');
        } else {
            reasonsHtml = '<li>Standard verification checks completed with no anomalous flags.</li>';
        }

        // Quarantined links
        let linksHtml = '';
        if (Array.isArray(links) && links.length > 0) {
            linksHtml = `
                <div style="margin-top: 18px;">
                    <div class="forensic-section-title">Quarantined Network Links (${links.length})</div>
                    <div style="overflow-x:auto;">
                        <table class="data-table" style="font-size:0.82rem; margin:0; width:100%;">
                            <thead>
                                <tr><th>Defanged Target</th><th>Domain</th><th>Security Flags</th></tr>
                            </thead>
                            <tbody>
                                ${links.map(l => {
                                    const flags = [];
                                    if (l.is_shortener) flags.push('URL Shortener');
                                    if (l.brand_spoofing) flags.push('Brand Spoofing');
                                    if (l.has_suspicious_tld) flags.push('Suspicious TLD');
                                    if (l.is_ip_address) flags.push('Direct IP');
                                    return `<tr>
                                        <td style="font-family:var(--font-mono); color:var(--primary); font-size:0.75rem;">${escapeHTML(l.defanged || '')}</td>
                                        <td>${escapeHTML(l.domain || '—')}</td>
                                        <td style="color:var(--red-threat); font-weight:600;">${escapeHTML(flags.join(', ') || 'Quarantined')}</td>
                                    </tr>`;
                                }).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>
            `;
        }

        // Supplementary next actions
        const nextSteps = [];
        if (isThreat) {
            nextSteps.push("Quarantine the submitted asset and restrict distribution pending incident resolution.");
            if (links && links.length > 0) {
                nextSteps.push(`Block or defang ${links.length} identified network URL(s) at firewall / perimeter.`);
            }
            if (indicators && indicators.length > 0) {
                nextSteps.push(`Escalate ${indicators.length} identified forensic indicator(s) to SOC team for correlation.`);
            }
            nextSteps.push("Preserve original file artifacts and cryptographic hashes for chain-of-custody audit.");
        } else {
            nextSteps.push("No immediate defensive action required — asset successfully passed all forensic checks.");
            nextSteps.push("Maintain standard defensive posture and routine security awareness monitoring.");
        }

        // Media details grid items
        const fileHash = s.file_hash || tech.sha256 || '';
        const fileName = s.file_name || tech.file_name || '';

        // Generate simple everyday explanation for history modal
        const simpleHist = generateSimpleReportSummary(s, mod);

        scanDetailBody.innerHTML = `
            <div class="forensic-report-wrapper">
                <!-- 0. Simple Everyday Summary Banner (Human-Centric View) -->
                <div class="simple-result-hero ${simpleHist.heroClass}" style="margin-bottom: 14px;">
                    <div class="simple-hero-main">
                        <span class="simple-hero-icon">${simpleHist.heroIcon}</span>
                        <div class="simple-hero-content">
                            <h2 class="simple-hero-title">${simpleHist.heroTitle}</h2>
                            <div class="simple-hero-meta">
                                <span class="simple-risk-pill ${simpleHist.simpleRiskClass}">${simpleHist.simpleRiskLevel}</span>
                                <span class="simple-scan-ref">Scan ID: <strong>${escapeHTML(s.scan_id || '—')}</strong></span>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Everyday 3-Card Summary -->
                <div class="everyday-explanation-container" style="margin-bottom: 18px;">
                    <div class="everyday-card">
                        <div class="everyday-card-header">
                            <span class="everyday-card-icon">🔍</span>
                            <span class="everyday-card-title">What did we find?</span>
                        </div>
                        <p class="everyday-card-body">${escapeHTML(simpleHist.whatFound)}</p>
                    </div>
                    <div class="everyday-card">
                        <div class="everyday-card-header">
                            <span class="everyday-card-icon">💡</span>
                            <span class="everyday-card-title">Why are we showing this result?</span>
                        </div>
                        <p class="everyday-card-body">${escapeHTML(simpleHist.whyResult)}</p>
                    </div>
                    <div class="everyday-card everyday-card-action">
                        <div class="everyday-card-header">
                            <span class="everyday-card-icon">🛡️</span>
                            <span class="everyday-card-title">What should you do?</span>
                        </div>
                        <p class="everyday-card-body">${escapeHTML(simpleHist.whatToDo)}</p>
                    </div>
                </div>

                <!-- 1. Header Bar -->
                <div class="forensic-header-bar">
                    <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                        <span class="modality-badge-indicator modality-badge-${(s.modality || 'text').toLowerCase()}">${mod}</span>
                        <span class="status-badge ${badgeClass}" style="font-size:0.95rem; padding:6px 14px;">${escapeHTML(verdict)}</span>
                        <span class="panel-badge" style="background:var(--bg-subtle); border:1px solid var(--border-color); color:var(--text-secondary); font-size:0.75rem;">${escapeHTML(s.threat_category || 'General Audit')}</span>
                    </div>
                    <div style="display:flex; gap:12px; align-items:center;">
                        <span class="risk-badge risk-${riskLevel.toLowerCase()}">Risk: ${escapeHTML(riskLevel)}</span>
                        <span style="font-family:var(--font-mono); font-weight:700; color:var(--primary); font-size:1.15rem;">${score}/100</span>
                    </div>
                </div>

                <!-- 2. Executive Assessment -->
                <div>
                    <div class="forensic-section-title">Executive Assessment</div>
                    <div class="forensic-assessment-card ${cardClass}">
                        <div class="forensic-stat-grid">
                            <div class="forensic-stat-cell">
                                <span class="forensic-stat-label">Risk Level</span>
                                <span class="forensic-stat-value" style="color:${isThreat ? 'var(--red-threat)' : (isWarn ? 'var(--amber-warn)' : 'var(--green-safe)')};">${escapeHTML(riskLevel)}</span>
                            </div>
                            <div class="forensic-stat-cell">
                                <span class="forensic-stat-label">Threat Score</span>
                                <span class="forensic-stat-value">${score} <span style="font-size:0.8rem; font-weight:normal; color:var(--text-muted);">/ 100</span></span>
                            </div>
                            <div class="forensic-stat-cell">
                                <span class="forensic-stat-label">Classification</span>
                                <span class="forensic-stat-value" style="font-size:0.95rem;">${escapeHTML(verdict)}</span>
                            </div>
                            <div class="forensic-stat-cell">
                                <span class="forensic-stat-label">Modality</span>
                                <span class="forensic-stat-value" style="font-size:0.95rem;">${escapeHTML(mod)}</span>
                            </div>
                        </div>
                        <div class="forensic-assessment-summary">
                            ${assessmentSummary}
                        </div>
                    </div>
                </div>

                <!-- 3. Scan Metadata -->
                <div>
                    <div class="forensic-section-title">Scan Metadata & Asset Profile</div>
                    <div class="forensic-meta-table">
                        <div class="forensic-meta-item">
                            <span class="meta-k">Scan ID</span>
                            <span class="meta-v" style="font-family:var(--font-mono); display:flex; align-items:center; gap:6px;">
                                <span>${escapeHTML(s.scan_id)}</span>
                                <button type="button" class="copy-btn" onclick="navigator.clipboard.writeText('${escapeHTML(s.scan_id)}')" title="Copy Scan ID">📋</button>
                            </span>
                        </div>
                        <div class="forensic-meta-item">
                            <span class="meta-k">Audit Date</span>
                            <span class="meta-v">${escapeHTML(s.created_at || s.timestamp || '—')}</span>
                        </div>
                        <div class="forensic-meta-item">
                            <span class="meta-k">Modality</span>
                            <span class="meta-v">${escapeHTML(mod)}</span>
                        </div>
                        <div class="forensic-meta-item">
                            <span class="meta-k">Threat Category</span>
                            <span class="meta-v">${escapeHTML(s.threat_category || verdict)}</span>
                        </div>
                        ${fileName ? `
                            <div class="forensic-meta-item">
                                <span class="meta-k">File Name</span>
                                <span class="meta-v">${escapeHTML(fileName)}</span>
                            </div>
                        ` : ''}
                        ${fileHash ? `
                            <div class="forensic-meta-item">
                                <span class="meta-k">SHA-256 Hash</span>
                                <span class="meta-v" style="font-family:var(--font-mono); font-size:0.75rem;">${escapeHTML(fileHash)}</span>
                            </div>
                        ` : ''}
                        ${tech.format ? `
                            <div class="forensic-meta-item">
                                <span class="meta-k">Container / Format</span>
                                <span class="meta-v">${escapeHTML(tech.format)}</span>
                            </div>
                        ` : ''}
                        ${tech.entropy != null ? `
                            <div class="forensic-meta-item">
                                <span class="meta-k">Entropy Score</span>
                                <span class="meta-v">${escapeHTML(tech.entropy)} / 8.0</span>
                            </div>
                        ` : ''}
                    </div>
                </div>

                <!-- 4. Evidence Sample -->
                <div>
                    <div class="forensic-section-title">Evidence Sample</div>
                    <div style="background:var(--bg-surface); border:1px solid var(--border-color); border-radius:var(--radius-sm); padding:14px; font-family:var(--font-mono); font-size:0.83rem; color:var(--text-primary); word-break:break-word; max-height:160px; overflow-y:auto;">
                        ${s.submitted_message ? escapeHTML(s.submitted_message) : (fileName ? `Binary forensic analysis conducted directly on asset: ${escapeHTML(fileName)}` : 'Payload data not retained under zero-knowledge storage policy.')}
                    </div>
                </div>

                <!-- 5. Evidence-Backed Findings -->
                <div>
                    <div class="forensic-section-title">Evidence-Backed Findings (${Array.isArray(indicators) ? indicators.length : 0})</div>
                    ${indListHtml}
                </div>

                <!-- 6. Detection Reasoning -->
                <div>
                    <div class="forensic-section-title">Detection Reasoning</div>
                    <ul class="reasons-list" style="margin:0; padding-left:18px;">
                        ${reasonsHtml}
                    </ul>
                </div>

                <!-- 7. Quarantined Links (if present) -->
                ${linksHtml}

                <!-- 8. Investigation Timeline -->
                <div>
                    <div class="forensic-section-title">Chronological Investigation Timeline</div>
                    <div class="forensic-timeline">
                        ${timelineHtml}
                    </div>
                </div>

                <!-- 9. Recommended Next Actions -->
                <div>
                    <div class="forensic-section-title">Recommended Next Actions</div>
                    <div class="forensic-directive-card ${isThreat ? 'threat' : 'clean'}">
                        <span class="forensic-directive-title">Primary Directive</span>
                        <span class="forensic-directive-content">${escapeHTML(s.recommended_action || (isThreat ? 'Quarantine asset immediately.' : 'Maintain standard defensive posture.'))}</span>
                        <ul class="forensic-next-actions">
                            ${nextSteps.map(step => `<li>${escapeHTML(step)}</li>`).join('')}
                        </ul>
                    </div>
                </div>

                <!-- 10. Footer / Action Bar -->
                <div class="modal-footer-actions" style="margin-top:10px; padding-top:16px; border-top:1px solid var(--border-color); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
                    <div style="font-size:0.78rem; color:var(--text-muted); font-family:var(--font-mono);">
                        <span>Scan ID: ${escapeHTML(s.scan_id)}</span> · <span>${escapeHTML(s.created_at || s.timestamp || '')}</span>
                    </div>
                    <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
                        <button type="button" class="btn-secondary" id="btn-modal-delete-scan" style="color:var(--red-threat); border-color:var(--red-border); padding:8px 14px; font-size:0.85rem; display:inline-flex; align-items:center; gap:6px; cursor:pointer;" title="Delete this scan record permanently">
                            🗑️ Delete Scan
                        </button>
                        <button type="button" class="btn-secondary" onclick="window.print()" style="padding:8px 14px; font-size:0.85rem; display:inline-flex; align-items:center; gap:6px; cursor:pointer;">
                            🖨️ Print Report
                        </button>
                        <a href="/api/scan/${encodeURIComponent(s.scan_id)}/pdf" class="btn-primary" style="padding:8px 18px; font-size:0.85rem; text-decoration:none; display:inline-flex; align-items:center; gap:6px;">
                            📥 Download PDF Report
                        </a>
                    </div>
                </div>
            </div>
        `;

        const btnModalDel = scanDetailBody.querySelector('#btn-modal-delete-scan');
        if (btnModalDel) {
            btnModalDel.addEventListener('click', async () => {
                if (!confirm(`Permanently delete scan ${s.scan_id}? This action is irreversible.`)) return;
                btnModalDel.disabled = true;
                btnModalDel.textContent = 'Deleting...';
                try {
                    const res = await fetch(`/api/scan/${encodeURIComponent(s.scan_id)}`, {
                        method: 'DELETE',
                        headers: { 'X-CSRF-Token': getCsrfToken() }
                    });
                    const d = await res.json();
                    if (res.ok && d.status === 'success') {
                        if (scanDetailModal) scanDetailModal.classList.add('hidden');
                        cachedHistoryItems = cachedHistoryItems.filter(item => item.scan_id !== s.scan_id);
                        renderFilteredHistory();
                        alert('Scan record deleted successfully.');
                    } else {
                        alert(d.message || 'Deletion failed.');
                        btnModalDel.disabled = false;
                        btnModalDel.textContent = '🗑️ Delete Scan';
                    }
                } catch (e) {
                    alert('Network error deleting scan.');
                    btnModalDel.disabled = false;
                    btnModalDel.textContent = '🗑️ Delete Scan';
                }
            });
        }
    }

    // -------------------------------------------------------------------------
    // 11. Standalone Safe Link Inspector Modal
    // -------------------------------------------------------------------------
    const linkInspectorModal = document.getElementById('link-inspector-modal');
    const btnOpenLinkInspector = document.getElementById('btn-open-link-inspector');
    const btnCloseLinkInspector = document.getElementById('btn-close-link-inspector');
    const btnRunLinkInspect = document.getElementById('btn-run-link-inspect');
    const quickLinkInput = document.getElementById('quick-link-input');
    const quickLinkLoading = document.getElementById('quick-link-loading');
    const quickLinkResult = document.getElementById('quick-link-result');

    if (btnOpenLinkInspector && linkInspectorModal) {
        btnOpenLinkInspector.addEventListener('click', () => {
            linkInspectorModal.classList.remove('hidden');
            if (quickLinkInput) {
                quickLinkInput.focus();
                quickLinkInput.select();
            }
        });
    }

    if (btnCloseLinkInspector && linkInspectorModal) {
        btnCloseLinkInspector.addEventListener('click', () => {
            linkInspectorModal.classList.add('hidden');
        });
        linkInspectorModal.addEventListener('click', (e) => {
            if (e.target === linkInspectorModal) linkInspectorModal.classList.add('hidden');
        });
    }

    async function executeLinkInspection() {
        if (!quickLinkInput || !quickLinkInput.value.trim()) {
            alert('Please enter a URL to inspect.');
            return;
        }
        const urlToInspect = quickLinkInput.value.trim();
        if (quickLinkLoading) quickLinkLoading.classList.remove('hidden');
        if (quickLinkResult) {
            quickLinkResult.classList.add('hidden');
            quickLinkResult.innerHTML = '';
        }

        try {
            const res = await fetch('/api/inspect-link', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': getCsrfToken()
                },
                body: JSON.stringify({ url: urlToInspect })
            });
            const data = await res.json();
            if (data.status === 'success' && data.inspection) {
                renderQuickLinkInspection(data.inspection);
            } else {
                quickLinkResult.innerHTML = `<p style="color:var(--red-threat); padding:10px 0;">${escapeHTML(data.message || 'Inspection failed.')}</p>`;
                quickLinkResult.classList.remove('hidden');
            }
        } catch (err) {
            console.error('Link inspection failed:', err);
            quickLinkResult.innerHTML = `<p style="color:var(--red-threat); padding:10px 0;">Network error executing link inspection.</p>`;
            quickLinkResult.classList.remove('hidden');
        } finally {
            if (quickLinkLoading) quickLinkLoading.classList.add('hidden');
        }
    }

    function renderQuickLinkInspection(ins) {
        if (!quickLinkResult) return;
        quickLinkResult.classList.remove('hidden');

        const cat = ins.category || 'STANDARD_UNVERIFIED';
        let catColor = '#15803d';
        let catBg = '#dcfce7';
        if (cat === 'CONFIRMED_THREAT_LURE') {
            catColor = '#b91c1c';
            catBg = '#fee2e2';
        } else if (cat === 'SUSPICIOUS_INDICATOR') {
            catColor = '#92400e';
            catBg = '#fef3c7';
        }

        const flags = [];
        if (ins.is_shortener) flags.push('URL Shortener');
        if (ins.brand_spoofing) flags.push('Brand Spoofing');
        if (ins.has_suspicious_tld) flags.push(`Suspicious TLD (${ins.tld || ''})`);
        if (ins.is_ip_address) flags.push('Direct IP Destination');
        if (ins.is_obfuscated) flags.push('Obfuscated Syntax');
        if (ins.is_ssrf_risk) flags.push('SSRF Loopback/Private Subnet Prohibited');

        const indicatorsListHtml = (ins.indicators && ins.indicators.length > 0)
            ? ins.indicators.map(i => `<li>${escapeHTML(i)}</li>`).join('')
            : '<li>Zero threat flags identified for this link structure.</li>';

        const reasonsListHtml = (ins.reasons && ins.reasons.length > 0)
            ? ins.reasons.map(r => `<li>${escapeHTML(r)}</li>`).join('')
            : '<li>Conforms to standard structural syntax.</li>';

        quickLinkResult.innerHTML = `
            <div style="background:var(--bg-card); border:1px solid var(--border-color); border-radius:var(--radius-sm); padding:14px; margin-top:10px;">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; flex-wrap:wrap; gap:8px;">
                    <span style="font-size:0.75rem; font-weight:700; color:${catColor}; background:${catBg}; padding:3px 10px; border-radius:999px;">
                        ${escapeHTML(cat)} · RISK: ${escapeHTML(ins.risk_level || 'LOW')}
                    </span>
                    <span style="font-size:0.72rem; color:var(--text-muted); font-family:var(--font-mono);">
                        Static Evaluation (No Execution)
                    </span>
                </div>
                
                <div style="margin-bottom:10px;">
                    <span style="font-size:0.72rem; color:var(--text-muted); text-transform:uppercase; font-weight:700;">Quarantined Defanged Target</span>
                    <div style="font-family:var(--font-mono); font-size:0.84rem; color:var(--primary); word-break:break-all; margin-top:2px;">
                        ${escapeHTML(ins.defanged || ins.url)}
                    </div>
                </div>

                <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:12px; font-size:0.78rem;">
                    <div class="tech-metric-card" style="padding:8px 10px;">
                        <span class="tech-metric-label">Parsed Domain</span>
                        <span class="tech-metric-val" style="font-size:0.8rem;">${escapeHTML(ins.domain || 'Unknown')}</span>
                    </div>
                    <div class="tech-metric-card" style="padding:8px 10px;">
                        <span class="tech-metric-label">SSRF Boundary Safe</span>
                        <span class="tech-metric-val" style="font-size:0.8rem; color:${ins.is_ssrf_risk ? 'var(--red-threat)' : 'var(--green-safe)'};">
                            ${ins.is_ssrf_risk ? '✗ Prohibited Subnet' : '✓ Loopback Safe'}
                        </span>
                    </div>
                </div>

                <div style="margin-bottom:10px;">
                    <span style="font-size:0.75rem; font-weight:700; color:var(--text-primary); display:block; margin-bottom:4px;">Detected Structural Indicators:</span>
                    <ul style="font-size:0.78rem; color:var(--text-secondary); margin:0; padding-left:18px;">
                        ${indicatorsListHtml}
                    </ul>
                </div>

                <div style="margin-bottom:10px;">
                    <span style="font-size:0.75rem; font-weight:700; color:var(--text-primary); display:block; margin-bottom:4px;">Forensic Rationale:</span>
                    <ul style="font-size:0.78rem; color:var(--text-secondary); margin:0; padding-left:18px;">
                        ${reasonsListHtml}
                    </ul>
                </div>

                ${ins.unverified_warning ? `
                    <div style="background:rgba(245,158,11,0.1); border:1px solid rgba(245,158,11,0.3); border-radius:4px; padding:8px 10px; font-size:0.74rem; color:#b45309; margin-top:8px;">
                        <strong>Static Boundary Warning:</strong> ${escapeHTML(ins.unverified_warning)}
                    </div>
                ` : ''}
            </div>
        `;
    }

    if (btnRunLinkInspect) {
        btnRunLinkInspect.addEventListener('click', executeLinkInspection);
    }
    if (quickLinkInput) {
        quickLinkInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') executeLinkInspection();
        });
    }

    // -------------------------------------------------------------------------
    // 11. Educational Toggle
    // -------------------------------------------------------------------------
    if (toggleEduBtn && eduContent) {
        toggleEduBtn.addEventListener('click', () => {
            if (eduContent.classList.contains('hidden')) {
                eduContent.classList.remove('hidden');
                toggleEduBtn.textContent = 'Hide Architecture';
            } else {
                eduContent.classList.add('hidden');
                toggleEduBtn.textContent = 'Show Architecture';
            }
        });
    }

    // Helper: HTML Escaping
    function escapeHTML(str) {
        if (!str) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    init();
});
