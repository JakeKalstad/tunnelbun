'use strict';
for (const field of document.querySelectorAll('textarea.copy-command')) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'quiet copy-command-button';
    button.textContent = 'Copy';
    button.addEventListener('click', async () => {
        field.focus();
        field.select();
        try {
            await navigator.clipboard.writeText(field.value);
            button.textContent = 'Copied';
        } catch (_) {
            button.textContent = 'Selected — press Ctrl+C';
        }
    });
    field.before(button);
}
