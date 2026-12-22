const attached = new WeakMap();

export function attach(list, reference) {
    dispose(list);

    let active = null;
    const rowSelector = '[data-reorder-id]';
    const rows = () => [...list.querySelectorAll(rowSelector)];
    const reorder = (row, index) => reference.invokeMethodAsync('ReorderAsync', row.dataset.reorderId, index);
    const clearTarget = () => {
        list.querySelectorAll('.router-rule-row--drop-target')
            .forEach(row => row.classList.remove('router-rule-row--drop-target'));
    };

    const finish = async (event, commit) => {
        if (!active || event.pointerId !== active.pointerId) return;

        const {handle, row, pointerId} = active;
        active = null;
        clearTarget();
        row.classList.remove('router-rule-row--dragging');
        if (handle.hasPointerCapture(pointerId))
            handle.releasePointerCapture(pointerId);

        if (!commit) return;

        const target = document.elementFromPoint(event.clientX, event.clientY)?.closest(rowSelector);
        if (!target || !list.contains(target) || target === row) return;

        const currentRows = rows();
        const from = currentRows.indexOf(row);
        const targetIndex = currentRows.indexOf(target);
        if (from < 0 || targetIndex < 0) return;

        const before = event.clientY < target.getBoundingClientRect().top + target.offsetHeight / 2;
        const to = targetIndex + (before ? 0 : 1) - (from < targetIndex ? 1 : 0);
        if (to !== from)
            await reorder(row, to);
    };

    const pointerDown = event => {
        if (event.button !== 0) return;
        const handle = event.target.closest('[data-reorder-handle]');
        if (!handle || !list.contains(handle)) return;

        const row = handle.closest(rowSelector);
        if (!row) return;

        event.preventDefault();
        handle.setPointerCapture(event.pointerId);
        active = {handle, row, pointerId: event.pointerId};
        row.classList.add('router-rule-row--dragging');
    };

    const pointerMove = event => {
        if (!active || event.pointerId !== active.pointerId) return;
        const target = document.elementFromPoint(event.clientX, event.clientY)?.closest(rowSelector);
        clearTarget();
        if (target && list.contains(target) && target !== active.row)
            target.classList.add('router-rule-row--drop-target');
    };

    const pointerUp = event => void finish(event, true);
    const pointerCancel = event => void finish(event, false);

    const keyDown = async event => {
        const handle = event.target.closest('[data-reorder-handle]');
        if (!handle || !list.contains(handle) || !['ArrowUp', 'ArrowDown'].includes(event.key)) return;

        const row = handle.closest(rowSelector);
        const currentRows = rows();
        const from = currentRows.indexOf(row);
        const to = from + (event.key === 'ArrowUp' ? -1 : 1);
        if (from < 0 || to < 0 || to >= currentRows.length) return;

        event.preventDefault();
        await reorder(row, to);
    };

    list.addEventListener('pointerdown', pointerDown);
    list.addEventListener('pointermove', pointerMove);
    list.addEventListener('pointerup', pointerUp);
    list.addEventListener('pointercancel', pointerCancel);
    list.addEventListener('keydown', keyDown);

    attached.set(list, {
        dispose() {
            list.removeEventListener('pointerdown', pointerDown);
            list.removeEventListener('pointermove', pointerMove);
            list.removeEventListener('pointerup', pointerUp);
            list.removeEventListener('pointercancel', pointerCancel);
            list.removeEventListener('keydown', keyDown);
            clearTarget();
            active?.row.classList.remove('router-rule-row--dragging');
            active = null;
        }
    });
}

export function refresh(list) {
    const state = attached.get(list);
    if (state) return;
}

export function dispose(list) {
    attached.get(list)?.dispose();
    attached.delete(list);
}
