// Blocks publishing until release metadata is real (n8n verification requires an author email).
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const problems = [];
if (!pkg.author?.email || pkg.author.email.endsWith('.invalid')) problems.push('set package.json author.email to a monitored address');
if (problems.length) {
	console.error(`prepublish check failed:\n- ${problems.join('\n- ')}`);
	process.exit(1);
}
