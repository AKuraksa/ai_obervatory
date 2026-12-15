module.exports = function endpoint(value) {
  if(typeof value !== 'string' || value.length>253) throw Error('Invalid endpoint');
  if(require('node:net').isIPv4(value) && /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(value)) return 'ip';
  if(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value)) return 'dns';
  throw Error('Use a canonical private IPv4 address or lowercase FQDN');
};
