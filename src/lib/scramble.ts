const CHARS =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#$%&*!?<>";

export function scramble(target: string, locked: number): string {
	let out = "";
	for (let i = 0; i < target.length; i++) {
		out +=
			i < locked
				? target[i]
				: CHARS[Math.floor(Math.random() * CHARS.length)];
	}
	return out;
}
