const attached = new WeakMap();

export function attach(field, input, list, reference) {
    const controller = new AbortController();
    const {signal} = controller;
    const body = field.closest('.drawer-body');
    const viewport = window.visualViewport;

    function position() {
        if (list.hidden) return;
        const anchor = field.getBoundingClientRect();
        const bounds = body.getBoundingClientRect();
        const viewportTop = viewport?.offsetTop ?? 0;
        const top = Math.max(bounds.top, viewportTop);
        const bottom = Math.min(bounds.bottom, viewportTop + (viewport?.height ?? window.innerHeight));
        const below = bottom - anchor.bottom - 4;
        const above = anchor.top - top - 4;
        list.style.left = `${anchor.left}px`;
        list.style.width = `${anchor.width}px`;
        list.style.maxHeight = '';
        const preferred = list.offsetHeight;
        const openAbove = below < preferred && above > below;
        const available = openAbove ? above : below;
        const visible = anchor.bottom > top && anchor.top < bottom && available > 0;
        list.style.visibility = visible ? '' : 'hidden';
        if (!visible) return;
        const height = Math.min(available, preferred);
        list.style.maxHeight = `${height}px`;
        list.style.top = `${openAbove ? anchor.top - 4 - height : anchor.bottom + 4}px`;
    }

    input.addEventListener('keydown', event => {
        if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
        const key = event.key;
        if (key === 'Escape' && list.hidden) return;
        if (key === 'Backspace' && (input.value || !field.querySelector('.protocol-picker__chip'))) return;
        if (!['ArrowDown', 'ArrowUp', 'Enter', 'Escape', 'Backspace'].includes(key)) return;
        event.preventDefault();
        event.stopPropagation();
        void reference.invokeMethodAsync('HandleKeyAsync', key);
    }, {signal});
    field.addEventListener('click', event => {
        if (event.target === field) input.focus();
    }, {signal});
    body.addEventListener('scroll', position, {signal});
    window.addEventListener('resize', position, {signal});
    viewport?.addEventListener('resize', position, {signal});
    viewport?.addEventListener('scroll', position, {signal});
    const resize = new ResizeObserver(position);
    resize.observe(field);
    resize.observe(body);
    attached.set(input, {
        list, position, dispose() {
            controller.abort();
            resize.disconnect();
        }
    });
}

export function refresh(input) {
    const {list, position} = attached.get(input);
    position();
    const option = list.querySelector('[aria-selected="true"]');
    if (!option) return;
    const item = option.getBoundingClientRect();
    const popup = list.getBoundingClientRect();
    if (item.top < popup.top) list.scrollTop -= popup.top - item.top;
    else if (item.bottom > popup.bottom) list.scrollTop += item.bottom - popup.bottom;
}

export function focus(input) {
    input.focus({preventScroll: true});
}

export function dispose(input) {
    attached.get(input)?.dispose();
    attached.delete(input);
}
