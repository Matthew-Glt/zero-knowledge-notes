/* API base path + safe JSON parsing (reverse-proxy friendly) */
(function () {
    'use strict';

    const meta = document.querySelector('meta[name="notes-base-path"]');
    const BASE = (meta && meta.content ? meta.content.trim() : '').replace(/\/$/, '');

    function url(path) {
        const p = path.startsWith('/') ? path : '/' + path;
        return BASE + p;
    }

    async function readJson(resp) {
        const text = await resp.text();
        const trimmed = text.trim();
        if (trimmed.startsWith('<') || trimmed.startsWith('<!')) {
            throw new Error(
                'Server returned HTML instead of JSON. Usually the reverse proxy is not ' +
                'sending /api/* to the Notes container (port 4861). Open in a new tab: ' +
                url('/api/auth/salt') + ' — you should see JSON with auth_salt and enc_salt.'
            );
        }
        try {
            return JSON.parse(text);
        } catch (e) {
            throw new Error('Server returned invalid JSON. Check proxy and container logs.');
        }
    }

    window.NotesApi = { url, readJson };
})();