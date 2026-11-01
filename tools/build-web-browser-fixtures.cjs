// SPDX-License-Identifier: AGPL-3.0-only
// Run after npm ci --prefix tests/fixtures/web-browser --ignore-scripts.
const path=require('node:path'),fs=require('node:fs');
const source=path.resolve(__dirname,'../tests/fixtures/web-browser');
const esbuild=require(path.join(source,'node_modules/esbuild'));
const output=path.resolve(process.argv[2]||'/tmp/cumo-web-framework-fixtures');
fs.mkdirSync(output,{recursive:true,mode:0o700});
for(const framework of ['react','vue','angular']){
  esbuild.buildSync({entryPoints:[path.join(source,framework+'.js')],outfile:path.join(output,framework+'.js'),bundle:true,minify:true,format:'iife',platform:'browser',legalComments:'eof',define:{'process.env.NODE_ENV':'"production"','__VUE_OPTIONS_API__':'true','__VUE_PROD_DEVTOOLS__':'false','__VUE_PROD_HYDRATION_MISMATCH_DETAILS__':'false','ngDevMode':'false'},logLevel:'warning'});
  console.log(framework+': '+fs.statSync(path.join(output,framework+'.js')).size+' bytes');
}
fs.copyFileSync(path.join(source,'package.json'),path.join(output,'versions.json'));
