const attached = new WeakMap();

export function attach(list, reference) {
    dispose(list);
    let active = null;
    const selector = '[data-reorder-id]';
    const rows = () => [...list.querySelectorAll(selector)];
    const clearTarget = () => list.querySelectorAll('.router-policy-tier--drop-target').forEach(row => row.classList.remove('router-policy-tier--drop-target'));
    const finish = async (event, commit) => {
        if (!active || active.pointerId !== event.pointerId) return;
        const {handle, row, pointerId} = active;
        active = null;
        clearTarget();
        row.classList.remove('router-policy-tier--dragging');
        if (handle.hasPointerCapture(pointerId)) handle.releasePointerCapture(pointerId);
        if (!commit) return;
        const target = document.elementFromPoint(event.clientX, event.clientY)?.closest(selector);
        if (!target || !list.contains(target) || target === row) return;
        const current = rows();
        const from = current.indexOf(row);
        const targetIndex = current.indexOf(target);
        const before = event.clientY < target.getBoundingClientRect().top + target.offsetHeight / 2;
        const to = targetIndex + (before ? 0 : 1) - (from < targetIndex ? 1 : 0);
        if (from >= 0 && targetIndex >= 0 && to !== from)
            await reference.invokeMethodAsync('ReorderTierAsync', row.dataset.reorderId, to);
    };
    const pointerDown = event => {
        if (event.button !== 0) return;
        const handle = event.target.closest('[data-reorder-handle]');
        const row = handle?.closest(selector);
        if (!row || !list.contains(handle)) return;
        event.preventDefault();
        handle.setPointerCapture(event.pointerId);
        active = {handle, row, pointerId: event.pointerId};
        row.classList.add('router-policy-tier--dragging');
    };
    const pointerMove = event => {
        if (!active || event.pointerId !== active.pointerId) return;
        const target = document.elementFromPoint(event.clientX, event.clientY)?.closest(selector);
        clearTarget();
        if (target && list.contains(target) && target !== active.row) target.classList.add('router-policy-tier--drop-target');
    };
    const pointerUp = event => void finish(event, true);
    const pointerCancel = event => void finish(event, false);
    list.addEventListener('pointerdown', pointerDown);
    list.addEventListener('pointermove', pointerMove);
    list.addEventListener('pointerup', pointerUp);
    list.addEventListener('pointercancel', pointerCancel);
    attached.set(list, {
        dispose() {
            list.removeEventListener('pointerdown', pointerDown);
            list.removeEventListener('pointermove', pointerMove);
            list.removeEventListener('pointerup', pointerUp);
            list.removeEventListener('pointercancel', pointerCancel);
            clearTarget();
            active?.row.classList.remove('router-policy-tier--dragging');
            active = null;
        }
    });
}

export function refresh(list) {
    attached.get(list);
}

export function dispose(list) {
    attached.get(list)?.dispose();
    attached.delete(list);
}
