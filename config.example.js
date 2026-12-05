// 配置模板：复制本文件为 config.js，然后填入你自己的密钥
//
//   cp config.example.js config.js
//
// config.js 已被 .gitignore 排除，不会被提交到仓库。
// secret 是 GitHub 开启 2FA 时给出的 Base32 字符串（大写字母 + 数字，通常 16 位）。

module.exports = {
  accounts: [
    { name: '张三', secret: 'AAAAAAAAAAAAAAAA' },
    { name: '李四', secret: 'BBBBBBBBBBBBBBBB' },
  ],
};
