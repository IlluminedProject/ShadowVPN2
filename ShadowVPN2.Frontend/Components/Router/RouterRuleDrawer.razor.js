const attached = new WeakMap();

export function attach(input, list, reference) {
    const controller = new AbortController();
    const signal = controller.signal;
    const drawerBody = input.closest('.drawer-body');
    const viewport = window.visualViewport;
    let options = [];
    let selected = -1;
    let request = 0;
    let pending = false;
    let lastQuery = null;

    function currentLine() {
        const caret = input.selectionStart;
        const start = caret === 0 ? 0 : input.value.lastIndexOf('\n', caret - 1) + 1;
        const end = input.value.indexOf('\n', caret);
        return {start, end: end < 0 ? input.value.length : end};
    }

    function show(visible) {
        list.hidden = !visible;
        input.setAttribute('aria-expanded', String(visible));
        if (visible && selected >= 0) input.setAttribute('aria-activedescendant', options[selected].id);
        else input.removeAttribute('aria-activedescendant');
    }

    function close() {
        request++;
        pending = false;
        lastQuery = null;
        options = [];
        selected = -1;
        show(false);
    }

    function position() {
        if (options.length === 0 || document.activeElement !== input) return;
        const bounds = input.getBoundingClientRect();
        const body = drawerBody.getBoundingClientRect();
        const style = getComputedStyle(input);
        const lineHeight = parseFloat(style.lineHeight);
        const {start} = currentLine();
        const row = input.value.slice(0, start).split('\n').length - 1;
        const rowTop = bounds.top + input.clientTop + parseFloat(style.paddingTop) + row * lineHeight - input.scrollTop;
        const rowBottom = rowTop + lineHeight;
        const viewportTop = viewport?.offsetTop ?? 0;
        const top = Math.max(body.top, viewportTop);
        const bottom = Math.min(body.bottom, viewportTop + (viewport?.height ?? window.innerHeight));
        if (rowBottom <= Math.max(top, bounds.top) || rowTop >= Math.min(bottom, bounds.bottom)) {
            show(false);
            return;
        }

        const gap = 4;
        const below = Math.min(bounds.bottom, rowBottom) + gap;
        const above = Math.max(bounds.top, rowTop) - gap;
        const roomBelow = bottom - below;
        const roomAbove = above - top;
        show(true);
        list.style.left = `${bounds.left}px`;
        list.style.width = `${bounds.width}px`;
        list.style.maxHeight = '';
        const preferred = list.getBoundingClientRect().height;
        const openAbove = roomBelow < preferred && roomAbove > roomBelow;
        const available = openAbove ? roomAbove : roomBelow;
        if (available < lineHeight) {
            show(false);
            return;
        }
        list.style.maxHeight = `${Math.min(available, preferred)}px`;
        list.style.top = `${openAbove ? above - list.getBoundingClientRect().height : below}px`;
    }

    function select(index) {
        options[selected]?.setAttribute('aria-selected', 'false');
        selected = index;
        const option = options[index];
        option.setAttribute('aria-selected', 'true');
        input.setAttribute('aria-activedescendant', option.id);
        const item = option.getBoundingClientRect();
        const popup = list.getBoundingClientRect();
        if (item.top < popup.top) list.scrollTop -= popup.top - item.top;
        else if (item.bottom > popup.bottom) list.scrollTop += item.bottom - popup.bottom;
    }

    async function update() {
        const {start, end} = currentLine();
        const text = input.value.slice(start, end);
        const comment = text.indexOf('#');
        if (input.selectionStart !== input.selectionEnd || (comment >= 0 && input.selectionStart > start + comment)) {
            close();
            return;
        }
        if (text === lastQuery) {
            position();
            return;
        }

        lastQuery = text;
        const version = ++request;
        pending = true;
        let suggestions;
        try {
            suggestions = await reference.invokeMethodAsync('GetSuggestions', text);
        } catch (error) {
            if (signal.aborted || version !== request) return;
            close();
            console.error('Could not load target suggestions', error);
            return;
        }
        if (signal.aborted || version !== request) return;
        pending = false;
        selected = -1;
        options = suggestions.map(([target, description], index) => {
            const option = document.createElement('li');
            option.id = `${list.id}-${index}`;
            option.className = 'list-group-item d-flex flex-wrap align-items-baseline gap-2';
            option.dataset.target = target;
            option.setAttribute('role', 'option');
            option.setAttribute('aria-selected', 'false');
            const code = document.createElement('code');
            code.textContent = target;
            const label = document.createElement('span');
            label.className = 'small text-body-secondary';
            label.textContent = description;
            option.append(code, label);
            return option;
        });
        list.replaceChildren(...options);
        list.scrollTop = 0;
        if (options.length === 0) show(false);
        else position();
    }

    function insert(item) {
        const {start, end} = currentLine();
        const text = input.value.slice(start, end);
        const commentStart = text.indexOf('#');
        const indentation = text.match(/^\s*/)[0];
        const target = item.dataset.target;
        const replacement = indentation + target;
        const comment = commentStart < 0 ? '' : ' ' + text.slice(commentStart);
        input.setRangeText(replacement + comment, start, end, 'start');
        input.setSelectionRange(start + replacement.length, start + replacement.length);
        close();
        lastQuery = input.value.slice(start, start + replacement.length + comment.length);
        input.dispatchEvent(new Event('input', {bubbles: true}));
        if (target.endsWith(':')) {
            lastQuery = null;
            void update();
        }
    }

    input.addEventListener('input', event => {
        if (!event.isComposing) void update();
    }, {signal});
    input.addEventListener('compositionend', () => void update(), {signal});
    input.addEventListener('click', () => {
        if (list.hidden && !pending) lastQuery = null;
        void update();
    }, {signal});
    input.addEventListener('focus', () => void update(), {signal});
    input.addEventListener('blur', close, {signal});
    input.addEventListener('scroll', position, {signal});
    drawerBody.addEventListener('scroll', position, {signal});
    window.addEventListener('resize', position, {signal});
    viewport?.addEventListener('resize', position, {signal});
    viewport?.addEventListener('scroll', position, {signal});
    input.addEventListener('keyup', event => {
        if (['ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown', 'ArrowUp', 'ArrowDown'].includes(event.key))
            void update();
    }, {signal});
    input.addEventListener('keydown', event => {
        if (event.isComposing || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey) return;
        if (event.key === 'Escape' && (!list.hidden || pending)) {
            event.preventDefault();
            event.stopPropagation();
            close();
            return;
        }
        if (list.hidden || pending) return;
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            const next = selected < 0 ? (event.key === 'ArrowDown' ? 0 : options.length - 1)
                : (selected + (event.key === 'ArrowDown' ? 1 : -1) + options.length) % options.length;
            select(next);
        } else if (selected >= 0 && (event.key === 'Enter' || event.key === 'Tab')) {
            event.preventDefault();
            insert(options[selected]);
        }
    }, {signal});
    list.addEventListener('pointerdown', event => {
        if (event.target.closest('[data-target]')) event.preventDefault();
    }, {signal});
    list.addEventListener('click', event => {
        const item = event.target.closest('[data-target]');
        if (item && !pending) insert(item);
    }, {signal});
    const resize = new ResizeObserver(position);
    resize.observe(input);
    resize.observe(drawerBody);
    attached.set(input, () => {
        controller.abort();
        resize.disconnect();
        close();
    });
    if (document.activeElement === input) void update();
}

export function dispose(input) {
    attached.get(input)?.();
    attached.delete(input);
}
