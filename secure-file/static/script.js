const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
dropzone.onclick = () => fileInput.click();
dropzone.ondragover = e => { e.preventDefault(); dropzone.classList.add('drag-over'); };
dropzone.ondragleave = () => dropzone.classList.remove('drag-over');
dropzone.ondrop = e => { e.preventDefault(); dropzone.classList.remove('drag-over'); uploadFile(e.dataTransfer.files[0]); };
fileInput.onchange = e => uploadFile(e.target.files[0]);

async function uploadFile(file) {
    if (!file) return;
    const formData = new FormData();
    formData.append('file', file);
    const expiry = document.getElementById('expiryDays')?.value;
    if (expiry) formData.append('expiry_days', expiry);
    const statusDiv = document.getElementById('uploadStatus');
    statusDiv.innerHTML = '<div class="alert alert-info">Encrypting & uploading...</div>';
    const res = await fetch('/upload', {
        method: 'POST',
        headers: { 'X-CSRFToken': csrfToken },
        body: formData
    });
    const data = await res.json();
    if (res.ok) { statusDiv.innerHTML = '<div class="alert alert-success">✅ ' + data.message + '</div>'; setTimeout(()=>location.reload(),1500); }
    else { statusDiv.innerHTML = '<div class="alert alert-danger">❌ ' + (data.error || 'Upload failed') + '</div>'; }
}

// Verify buttons
document.querySelectorAll('.verify-btn').forEach(btn => {
    btn.onclick = async () => {
        const id = btn.dataset.id;
        const span = btn.parentElement.querySelector('.verify-result') || document.createElement('span');
        span.innerText = 'Verifying...';
        btn.after(span);
        const res = await fetch(`/verify/${id}`);
        const data = await res.json();
        span.innerHTML = data.signature_valid ? '✅ Valid' : '❌ Invalid';
    };
});

// Preview buttons
const previewContentEl = document.getElementById('previewContent');
const previewTitleEl = document.getElementById('previewTitle');
const binaryBadgeEl = document.getElementById('binaryBadge');
const copyPreviewBtn = document.getElementById('copyPreviewBtn');
const previewMediaEl = document.getElementById('previewMedia');

const selectAllFiles = document.getElementById('selectAllFiles');
if (selectAllFiles) {
    selectAllFiles.addEventListener('change', () => {
        document.querySelectorAll('.file-select').forEach(cb => {
            cb.checked = selectAllFiles.checked;
        });
    });
}

if (copyPreviewBtn) {
    copyPreviewBtn.addEventListener('click', async () => {
        const text = previewContentEl?.innerText || '';
        if (!text.trim()) return;
        try {
            await navigator.clipboard.writeText(text);
            copyPreviewBtn.innerText = 'Copied';
            setTimeout(() => { copyPreviewBtn.innerText = 'Copy'; }, 1200);
        } catch {
            copyPreviewBtn.innerText = 'Copy failed';
            setTimeout(() => { copyPreviewBtn.innerText = 'Copy'; }, 1200);
        }
    });
}

document.querySelectorAll('.preview-btn').forEach(btn => {
    btn.onclick = async () => {
        const id = btn.dataset.id;
        const res = await fetch(`/preview/${id}`);
        const data = await res.json();
        const modal = new bootstrap.Modal(document.getElementById('previewModal'));
        if (data.success) {
            if (previewTitleEl) {
                previewTitleEl.innerText = data.filename ? `File Preview - ${data.filename}` : 'File Preview';
            }
            if (binaryBadgeEl) {
                binaryBadgeEl.style.display = data.is_binary ? 'inline-block' : 'none';
            }
            if (previewMediaEl) previewMediaEl.innerHTML = '';
            if (previewContentEl) {
                if (data.render_mode === 'image') {
                    previewContentEl.innerText = '';
                    if (previewMediaEl) {
                        previewMediaEl.innerHTML = `<img src="data:${data.mime_type};base64,${data.content_b64}" class="img-fluid rounded border" alt="Image preview">`;
                    }
                } else if (data.render_mode === 'pdf') {
                    previewContentEl.innerText = '';
                    if (previewMediaEl) {
                        previewMediaEl.innerHTML = `<iframe src="data:${data.mime_type};base64,${data.content_b64}" style="width:100%;height:420px;border:1px solid #ddd;border-radius:8px;"></iframe>`;
                    }
                } else {
                    previewContentEl.innerText = data.content;
                }
            }
            modal.show();
        } else {
            if (previewTitleEl) previewTitleEl.innerText = 'File Preview';
            if (binaryBadgeEl) binaryBadgeEl.style.display = 'none';
            if (previewMediaEl) previewMediaEl.innerHTML = '';
            if (previewContentEl) previewContentEl.innerText = data.error || 'Preview failed';
            modal.show();
        }
    };
});

// Search by hash
const searchInput = document.getElementById('hashSearch');
if (searchInput) {
    searchInput.oninput = async () => {
        const hash = searchInput.value.trim();
        if (hash.length < 6) return;
        const res = await fetch(`/search_by_hash?hash=${encodeURIComponent(hash)}`);
        const files = await res.json();
        const resultsDiv = document.getElementById('searchResults');
        if (files.length) {
            resultsDiv.innerHTML = '<ul class="list-group">' + files.map(f => `<li class="list-group-item">${f.name} - ${f.hash.slice(0,16)}... <a href="/decrypt/${f.id}" class="btn btn-sm btn-primary">Decrypt</a></li>`).join('') + '</ul>';
        } else {
            resultsDiv.innerHTML = '<div class="alert alert-warning">No files found</div>';
        }
    };
}