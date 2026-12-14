export default {poweredByHeader:false,devIndicators:false,experimental:{cpus:2}, async headers(){return [{source:'/:path*',headers:[
 {key:'Cache-Control',value:'private, no-store'},
 {key:'Content-Security-Policy',value:"default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"},
 {key:'Referrer-Policy',value:'no-referrer'},
 {key:'X-Content-Type-Options',value:'nosniff'}
]}]}}
