const crypto = require('crypto');
const base32Decode = require('base32-decode');

// 生成 HMAC-based One-Time Password (HOTP)
function generateHOTP(key, counter, digits = 6) {
  // 将计数器转换为 8 字节 Buffer
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigInt64BE(BigInt(counter), 0);

  // 使用 HMAC-SHA1 计算
  const hmac = crypto.createHmac('sha1', key).update(counterBuffer).digest();

  // 取最后一个字节的低四位作为偏移量
  const offset = hmac[hmac.length - 1] & 0x0f;

  // 动态截断
  let dynamicPassword = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff);

  dynamicPassword %= 10 ** digits;
  return dynamicPassword.toString().padStart(digits, '0');
}

// 当前时间对应的计数器
function getCounter(timeStep = 30) {
  return Math.floor(Date.now() / 1000 / timeStep);
}

// 生成 TOTP
function generateTOTP(key, timeStep = 30, digits = 6) {
  return generateHOTP(key, getCounter(timeStep), digits);
}

// 读取配置（密钥不写在代码里）
let config;
try {
  config = require('./config');
} catch (err) {
  console.error('找不到 config.js，请先执行：cp config.example.js config.js');
  process.exit(1);
}

const accounts = config.accounts || [];
if (accounts.length === 0) {
  console.error('config.js 里没有任何账号');
  process.exit(1);
}

const timeStep = 30;
const remaining = timeStep - (Math.floor(Date.now() / 1000) % timeStep);

for (const { name, secret } of accounts) {
  const key = Buffer.from(base32Decode(secret, 'RFC3548'));
  console.log(`${name}\t${generateTOTP(key, timeStep)}\t剩余 ${remaining}s`);
}
