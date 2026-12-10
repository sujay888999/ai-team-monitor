import { execSync } from 'node:child_process';

// Use netstat to find the PID listening on port 3210
const output = execSync('netstat -ano', { encoding: 'utf8' });
const lines = output.split('\n');
for (const line of lines) {
  if (line.includes(':3210') && line.includes('LISTENING')) {
    const parts = line.trim().split(/\s+/);
    const pid = parts[parts.length - 1];
    if (pid && pid !== '0') {
      try {
        execSync(`taskkill /F /PID ${pid}`, { encoding: 'utf8' });
        console.log(`Stopped PID ${pid} on port 3210`);
      } catch {
        console.log(`Failed to stop PID ${pid}`);
      }
    }
  }
}
console.log('Port 3210 check complete');
