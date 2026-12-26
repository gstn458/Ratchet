const { execSync, spawn } = require('child_process');
execSync('openssl genrsa -out key.pem 2048'); // expect: RSA-2048
spawn('openssl', ['dhparam', '2048']); // expect: DH-2048
const help = 'openssl genrsa 1024';
/openssl /.exec(line);
