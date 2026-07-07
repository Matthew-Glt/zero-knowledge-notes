/* ── Notes Module ──
   Notes CRUD operations, rendering, search, markdown preview.
   Relies on Crypto (global) and a global NotesAPI (from app.js).
*/

const NotesUI = (() => {
    const apiFetch = (path, opts) => fetch(NotesApi.url(path), opts);
    // ── State ──
    let notes = [];              // decrypted notes cache
    let currentNoteId = null;    // ID of note being edited
    let saveTimer = null;
    let encryptionKey = null;

    // ── DOM refs (populated on init) ──
    const el = {};

    function init(domRefs) {
        Object.assign(el, domRefs);
        bindEvents();
    }

    function setEncryptionKey(key) {
        encryptionKey = key;
    }

    function bindEvents() {
        // New note
        el.newNoteBtn.addEventListener('click', createNewNote);

        // Search
        el.searchToggleBtn.addEventListener('click', () => {
            el.searchBar.classList.remove('hidden');
            el.searchInput.focus();
        });
        el.searchCloseBtn.addEventListener('click', () => {
            el.searchBar.classList.add('hidden');
            el.searchInput.value = '';
            renderNotes();
        });
        el.searchInput.addEventListener('input', () => {
            renderNotes(el.searchInput.value.trim().toLowerCase());
        });

        // Editor
        el.noteCloseBtn.addEventListener('click', closeEditor);
        el.noteDeleteBtn.addEventListener('click', deleteCurrentNote);
        el.notePinBtn.addEventListener('click', togglePinCurrentNote);
        el.noteTitle.addEventListener('input', scheduleAutoSave);
        el.noteContent.addEventListener('input', scheduleAutoSave);

        // Edit / Preview tabs
        el.editTabBtn.addEventListener('click', () => {
            el.editTabBtn.classList.add('active');
            el.previewTabBtn.classList.remove('active');
            el.noteContent.classList.remove('hidden');
            el.notePreview.classList.add('hidden');
        });
        el.previewTabBtn.addEventListener('click', () => {
            el.previewTabBtn.classList.add('active');
            el.editTabBtn.classList.remove('active');
            el.noteContent.classList.add('hidden');
            el.notePreview.classList.remove('hidden');
            renderMarkdownPreview();
        });

        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            // Escape closes editor
            if (e.key === 'Escape' && !el.editorOverlay.classList.contains('hidden')) {
                closeEditor();
            }
            // Ctrl+Enter creates new note
            if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                if (el.notesView.classList.contains('hidden')) return;
                e.preventDefault();
                createNewNote();
            }
            // Ctrl+S saves
            if ((e.ctrlKey || e.metaKey) && e.key === 's') {
                if (!el.editorOverlay.classList.contains('hidden')) {
                    e.preventDefault();
                    saveCurrentNote();
                }
            }
        });
    }

    // ── Load & Render ──

    async function loadNotes() {
        try {
            const resp = await apiFetch('/api/notes', { credentials: 'include' });
            if (!resp.ok) throw new Error('Failed to load notes');
            const data = await NotesApi.readJson(resp);

            notes = [];
            for (const encrypted of data.notes) {
                try {
                    const plain = await Crypto.decryptNote(
                        encryptionKey,
                        encrypted.ciphertext,
                        encrypted.iv,
                        encrypted.auth_tag
                    );
                    notes.push({
                        id: encrypted.id,
                        title: plain.title || 'Untitled',
                        content: plain.content || '',
                        tags: plain.tags || [],
                        pinned: plain.pinned || false,
                        created_at: encrypted.created_at,
                        updated_at: encrypted.updated_at,
                        _ciphertext: encrypted.ciphertext,
                        _iv: encrypted.iv,
                        _authTag: encrypted.auth_tag
                    });
                } catch (e) {
                    // Can't decrypt — skip (corrupted note or wrong key)
                    notes.push({
                        id: encrypted.id,
                        title: '[Cannot decrypt]',
                        content: '',
                        tags: [],
                        pinned: false,
                        created_at: encrypted.created_at,
                        updated_at: encrypted.updated_at,
                        _decryptError: true
                    });
                }
            }

            // Sort: pinned first, then by updated_at
            notes.sort((a, b) => {
                if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
                return new Date(b.updated_at) - new Date(a.updated_at);
            });

            renderNotes();
        } catch (e) {
            console.error('Failed to load notes:', e);
        }
    }

    function renderNotes(searchQuery) {
        el.notesList.innerHTML = '';

        let filtered = notes;
        if (searchQuery) {
            filtered = notes.filter(n => {
                const title = n.title.toLowerCase();
                const content = n.content.toLowerCase();
                const tags = n.tags.join(' ').toLowerCase();
                return title.includes(searchQuery) ||
                       content.includes(searchQuery) ||
                       tags.includes(searchQuery);
            });
        }

        if (filtered.length === 0) {
            el.notesList.innerHTML = `
                <div class="empty-state">
                    <p>${searchQuery ? 'No matching notes.' : 'No notes yet.'}</p>
                    <p>Tap ＋ to create one.</p>
                </div>
            `;
            return;
        }

        for (const note of filtered) {
            const item = document.createElement('div');
            item.className = 'note-item' + (note.pinned ? ' pinned' : '');
            item.dataset.id = note.id;

            const preview = note.content
                .replace(/[#*`\[\]()>~_|]/g, '') // strip basic markdown symbols
                .substring(0, 150);

            const tagsHtml = note.tags.length
                ? `<div class="note-item-tags">${note.tags.map(t => `<span class="note-tag">${escapeHtml(t)}</span>`).join('')}</div>`
                : '';

            item.innerHTML = `
                <div class="note-item-title">${escapeHtml(note.title)}</div>
                <div class="note-item-preview">${escapeHtml(preview)}</div>
                <div class="note-item-meta">
                    <span>${formatDate(note.updated_at)}</span>
                    ${tagsHtml}
                </div>
            `;

            item.addEventListener('click', () => openNote(note.id));
            el.notesList.appendChild(item);
        }
    }

    // ── CRUD ──

    async function createNewNote() {
        if (!encryptionKey) {
            alert('Encryption key not loaded. Sign out and sign in again.');
            return;
        }
        const now = new Date().toISOString();
        const noteData = { title: '', content: '', tags: [], pinned: false };

        const { ciphertext, iv, authTag } = await Crypto.encryptNote(encryptionKey, noteData);

        try {
            const resp = await apiFetch('/api/notes', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({ ciphertext, iv, auth_tag: authTag })
            });
            if (!resp.ok) throw new Error('Failed to create note');
            const data = await NotesApi.readJson(resp);

            // Add to local cache
            notes.unshift({
                id: data.id,
                title: '',
                content: '',
                tags: [],
                pinned: false,
                created_at: data.created_at,
                updated_at: data.updated_at,
                _ciphertext: ciphertext,
                _iv: iv,
                _authTag: authTag
            });

            renderNotes();
            openNote(data.id);
        } catch (e) {
            console.error('Failed to create note:', e);
            alert(e.message || 'Could not create note. Try signing in again.');
        }
    }

    async function openNote(id) {
        currentNoteId = id;
        const note = notes.find(n => n.id === id);
        if (!note) return;

        el.noteTitle.value = note.title;
        el.noteContent.value = note.content;
        el.notePreview.classList.add('hidden');
        el.noteContent.classList.remove('hidden');
        el.editTabBtn.classList.add('active');
        el.previewTabBtn.classList.remove('active');

        // Enable/disable pin based on whether it has decrypt error
        el.notePinBtn.style.opacity = note._decryptError ? '0.3' : '1';

        el.editorOverlay.classList.remove('hidden');
        el.noteTitle.focus();
        updateStatus('');

        // Focus the title if empty, otherwise content
        if (!note.title) {
            el.noteTitle.focus();
        } else {
            el.noteContent.focus();
        }
    }

    function closeEditor() {
        if (saveTimer) {
            clearTimeout(saveTimer);
            saveTimer = null;
        }
        saveCurrentNote().then(() => {
            el.editorOverlay.classList.add('hidden');
            currentNoteId = null;
            el.noteTitle.value = '';
            el.noteContent.value = '';
            el.notePreview.innerHTML = '';
        });
    }

    async function saveCurrentNote() {
        if (currentNoteId === null) return;

        const note = notes.find(n => n.id === currentNoteId);
        if (!note || note._decryptError) return;

        const title = el.noteTitle.value.trim() || 'Untitled';
        const content = el.noteContent.value;

        // Build the plaintext payload
        const noteData = {
            title,
            content,
            tags: note.tags,
            pinned: note.pinned
        };

        try {
            const { ciphertext, iv, authTag } = await Crypto.encryptNote(encryptionKey, noteData);

            const resp = await apiFetch(`/api/notes/${currentNoteId}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({ ciphertext, iv, auth_tag: authTag })
            });
            if (!resp.ok) throw new Error('Failed to save');
            const data = await NotesApi.readJson(resp);

            // Update local cache
            note.title = title;
            note.content = content;
            note.updated_at = data.updated_at || note.updated_at;
            note._ciphertext = ciphertext;
            note._iv = iv;
            note._authTag = authTag;

            updateStatus('Saved');
            renderNotes();
        } catch (e) {
            console.error('Failed to save note:', e);
            updateStatus('Save failed');
        }
    }

    function scheduleAutoSave() {
        updateStatus('Unsaved changes…');
        if (saveTimer) clearTimeout(saveTimer);
        saveTimer = setTimeout(() => {
            saveTimer = null;
            saveCurrentNote();
        }, 2000);
    }

    async function deleteCurrentNote() {
        if (currentNoteId === null) return;
        if (!confirm('Delete this note? This cannot be undone.')) return;

        try {
            const resp = await apiFetch(`/api/notes/${currentNoteId}`, {
                method: 'DELETE',
                credentials: 'include'
            });
            if (!resp.ok) throw new Error('Failed to delete');

            notes = notes.filter(n => n.id !== currentNoteId);
            el.editorOverlay.classList.add('hidden');
            currentNoteId = null;
            renderNotes();
        } catch (e) {
            console.error('Failed to delete note:', e);
        }
    }

    async function togglePinCurrentNote() {
        if (currentNoteId === null) return;
        const note = notes.find(n => n.id === currentNoteId);
        if (!note || note._decryptError) return;

        note.pinned = !note.pinned;

        // Re-encrypt and save
        const noteData = {
            title: el.noteTitle.value.trim() || 'Untitled',
            content: el.noteContent.value,
            tags: note.tags,
            pinned: note.pinned
        };

        try {
            const { ciphertext, iv, authTag } = await Crypto.encryptNote(encryptionKey, noteData);
            const resp = await apiFetch(`/api/notes/${currentNoteId}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({ ciphertext, iv, auth_tag: authTag })
            });
            if (!resp.ok) throw new Error('Failed to update pin');

            note._ciphertext = ciphertext;
            note._iv = iv;
            note._authTag = authTag;

            // Re-sort and re-render
            notes.sort((a, b) => {
                if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
                return new Date(b.updated_at) - new Date(a.updated_at);
            });
            renderNotes();
        } catch (e) {
            console.error('Failed to toggle pin:', e);
        }
    }

    // ── Markdown Preview ──

    function renderMarkdownPreview() {
        const content = el.noteContent.value || '';
        el.notePreview.innerHTML = simpleMarkdown(content);
    }

    /**
     * Simple markdown renderer — no dependencies, ~50 lines.
     * Supports: headings, bold, italic, links, code, code blocks,
     * lists (ordered/unordered), blockquotes, images, horizontal rules.
     */
    function simpleMarkdown(text) {
        let html = escapeHtml(text);

        // Code blocks (before inline code)
        html = html.replace(/```(\w*)\n([\s\S]*?)```/g, (_, lang, code) => {
            return `<pre><code>${escapeHtml(code)}</code></pre>`;
        });

        // Inline code
        html = html.replace(/`([^`]+)`/g, '<code>$1</code>');

        // Headings
        html = html.replace(/^### (.+)$/gm, '<h3>$1</h3>');
        html = html.replace(/^## (.+)$/gm, '<h2>$1</h2>');
        html = html.replace(/^# (.+)$/gm, '<h1>$1</h1>');

        // Horizontal rules
        html = html.replace(/^---$/gm, '<hr>');

        // Blockquotes
        html = html.replace(/^> (.+)$/gm, '<blockquote>$1</blockquote>');

        // Unordered lists
        html = html.replace(/^- (.+)$/gm, '<li>$1</li>');
        html = html.replace(/(<li>.*<\/li>\n?)+/g, '<ul>$&</ul>');

        // Ordered lists
        html = html.replace(/^\d+\. (.+)$/gm, '<li>$1</li>');

        // Images
        html = html.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, '<img src="$2" alt="$1">');

        // Links
        html = html.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');

        // Bold + italic (bold first)
        html = html.replace(/\*\*\*(.+?)\*\*\*/g, '<strong><em>$1</em></strong>');
        html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
        html = html.replace(/\*(.+?)\*/g, '<em>$1</em>');

        // Strikethrough
        html = html.replace(/~~(.+?)~~/g, '<del>$1</del>');

        // Paragraphs — wrap remaining lines
        const lines = html.split('\n');
        const result = [];
        let inBlock = false;

        for (let line of lines) {
            const trimmed = line.trim();
            if (!trimmed) {
                if (!inBlock) result.push('<br>');
                continue;
            }
            // Skip lines that are already wrapped in block HTML
            if (trimmed.startsWith('<h') || trimmed.startsWith('<pre') || trimmed.startsWith('<blockquote') ||
                trimmed.startsWith('<ul') || trimmed.startsWith('<li') || trimmed.startsWith('<hr') ||
                trimmed.startsWith('<img') || trimmed.startsWith('<div') || trimmed.endsWith('</pre>') ||
                trimmed.endsWith('</ul>') || trimmed.endsWith('</blockquote>')) {
                result.push(trimmed);
                continue;
            }
            result.push(`<p>${trimmed}</p>`);
        }

        return result.join('\n');
    }

    // ── Helpers ──

    function updateStatus(msg) {
        el.noteStatus.textContent = msg;
    }

    function formatDate(iso) {
        try {
            const d = new Date(iso);
            const now = new Date();
            const diff = now - d;
            if (diff < 60000) return 'Just now';
            if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
            if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
            return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
        } catch {
            return '';
        }
    }

    function escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    return {
        init,
        setEncryptionKey,
        loadNotes,
        renderNotes
    };
})();
