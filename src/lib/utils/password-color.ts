export type CharCategory = 'letter' | 'digit' | 'symbol';

export interface ColoredCharSegment {
	text: string;
	category: CharCategory;
}

export function classifyChar(ch: string): CharCategory {
	if (/[0-9]/.test(ch)) return 'digit';
	if (/[\p{L}]/u.test(ch)) return 'letter';
	return 'symbol';
}

export function splitPasswordForHighlight(value: string): ColoredCharSegment[] {
	const segments: ColoredCharSegment[] = [];
	for (const ch of value) {
		const category = classifyChar(ch);
		const last = segments[segments.length - 1];
		if (last && last.category === category) {
			last.text += ch;
		} else {
			segments.push({ text: ch, category });
		}
	}
	return segments;
}

export function charCategoryClass(category: CharCategory): string {
	switch (category) {
		case 'digit':
			return 'text-char-digit';
		case 'symbol':
			return 'text-char-symbol';
		default:
			return 'text-char-letter';
	}
}
