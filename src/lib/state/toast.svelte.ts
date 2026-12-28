export type ToastVariant = 'info' | 'success' | 'warning' | 'error';

export interface ToastMessage {
	id: number;
	variant: ToastVariant;
	message: string;
}

class ToastState {
	items = $state<ToastMessage[]>([]);
	private nextId = 1;
	private timers = new Map<number, ReturnType<typeof setTimeout>>();

	get toasts(): ToastMessage[] {
		return this.items;
	}

	push(message: string, variant: ToastVariant = 'info', durationMs = 3500): number {
		const id = this.nextId++;
		this.items = [...this.items, { id, variant, message }];
		if (durationMs > 0) {
			const timer = setTimeout(() => this.dismiss(id), durationMs);
			this.timers.set(id, timer);
		}
		return id;
	}

	dismiss(id: number): void {
		const timer = this.timers.get(id);
		if (timer) {
			clearTimeout(timer);
			this.timers.delete(id);
		}
		this.items = this.items.filter((item) => item.id !== id);
	}

	clear(): void {
		for (const timer of this.timers.values()) {
			clearTimeout(timer);
		}
		this.timers.clear();
		this.items = [];
	}
}

export const toastState = new ToastState();
