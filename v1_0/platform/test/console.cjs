// Loopback only. No external traffic or browser certificate overrides.
module.exports=async function check(viewer,admin){
 const {chromium}=require(process.env.PW_MODULE||'playwright-core');
 const app=require('next')({dev:false,dir:require('node:path').resolve(__dirname,'..')});
 await app.prepare();
 const ui=require('node:http').createServer(app.getRequestHandler());ui.listen(0,'127.0.0.1');
 await require('node:events').once(ui,'listening');
 process.env.__NEXT_PRIVATE_ORIGIN='http://127.0.0.1:'+ui.address().port;
 let browser;
 try{
  browser=await chromium.launch({channel:'chromium',headless:true,chromiumSandbox:true,args:['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
  const page=await browser.newPage();
  page.setDefaultTimeout(7500);
  await page.goto('http://127.0.0.1:'+ui.address().port);
  for(const key of [viewer,admin]){
   await page.waitForLoadState('networkidle');
   await page.locator('input[name=key]').fill(key);
   await page.locator('button').click();
   await page.getByRole('heading',{name:'Overview'}).waitFor();
   await page.getByText('chatgpt',{exact:true}).waitFor();
   await page.getByRole('cell',{name:'51',exact:true}).waitFor();
   for(const name of ['AI Services','Applications','File Exposure','Permissions','Coverage','Sensors','Reports','Administration','Deployment Center','System Health']){
     await page.getByRole('link',{name,exact:true}).click();
     await page.locator('h1').getByText(name,{exact:true}).or(page.getByRole('heading',{name,exact:true,level:1})).first().waitFor();
     if(name==='Applications'&&process.env.ENDPOINT_TEST==='1')await page.getByRole('cell',{name:'cursor',exact:true}).waitFor();
     if(name==='Sensors'){
       if(key===viewer)await page.getByText('Key details require administrator access.').waitFor();
       else {
        await page.getByRole('button',{name:'Revoke'}).first().waitFor();
        if(process.env.ENDPOINT_TEST==='1'){
         await page.getByText('LAB-PC-017',{exact:true}).waitFor();
         await page.waitForLoadState('networkidle');
         const search=page.getByRole('searchbox');
         await search.fill('missing-device');
         await page.getByText('No matching sensors.').waitFor();
         await search.fill('pc-017');
         await page.getByText('LAB-PC-017',{exact:true}).waitFor();
         await page.getByRole('button',{name:'Reset'}).click();
         await page.getByText('Edit manual name',{exact:true}).first().click();
         await page.getByLabel('Short hostname').first().fill('ROOM-021');
         await page.getByRole('button',{name:'Save'}).first().click();
         await page.getByText('ROOM-021',{exact:true}).waitFor();
         if(page.url().includes('pc-017'))throw Error('Search escaped inventory');
        }
       }
     }
   }
   await page.waitForLoadState('networkidle');
   await page.getByRole('button',{name:/Sign out/}).click();
   await page.getByRole('heading',{name:'Sign in'}).waitFor();
  }
  console.log('PASS Next console, all eleven sections, viewer and admin, logout');
 }finally{await browser?.close();ui.close();await app.close()}
};
