// Akun email Polyester via API key Ed25519 (grind-script ak_1e80750d...).
// Seed terenkripsi email-apikey-seed.txt.enc + ~/.polyester-email-key (600).
// MODE=test|claim|grind ROUNDS=200
import crypto from 'crypto'; import fs from 'fs'; import os from 'os'; import path from 'path';
import { execFileSync } from 'child_process';
const API='https://api.testnet.polyester.com';
const KEY_ID='ak_1e80750d5cf92ab28c16b7998b083a0f';
const HEADERS={'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36','Accept':'application/json','Content-Type':'application/json','Origin':'https://testnet.polyester.com','Referer':'https://testnet.polyester.com/'};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const pick=(o,...ks)=>{for(const k of ks)if(o&&o[k]!=null)return o[k];return null;};
// Seed: lokal (file kunci) atau GitHub Actions (email-bundle.b64 + passphrase secret).
let seedB64;
const bundlePath=path.join(process.cwd(),'email-bundle.b64');
const pass=process.env.WALLET_PASSPHRASE||process.env.POLYESTER_PASSPHRASE;
if(fs.existsSync(bundlePath)&&pass){
  const encPath=path.join(os.tmpdir(),'email-bundle.enc');
  fs.writeFileSync(encPath,Buffer.from(fs.readFileSync(bundlePath,'utf8').trim(),'base64'));
  seedB64=execFileSync('openssl',['enc','-d','-aes-256-cbc','-pbkdf2','-pass',`pass:${pass}`,'-in',encPath],{encoding:'utf8'}).trim();
  fs.rmSync(encPath,{force:true});
}else{
  const keyfile=path.join(os.homedir(),'workspace/.polyester-email-key');
  seedB64=execFileSync('openssl',['enc','-d','-aes-256-cbc','-pbkdf2','-pass',`file:${keyfile}`,'-in',path.join(os.homedir(),'workspace/polyester/email-apikey-seed.txt.enc')],{encoding:'utf8'}).trim();
}
const seed=Buffer.from(seedB64,'base64');
const priv=crypto.createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});
let tmpDir=fs.mkdtempSync(path.join(os.tmpdir(),'poly-email-'));
function signed(method,apiPath,body=null){
  const bodyStr=body?JSON.stringify(body):''; const ts=String(Date.now()); const recv='30000';
  const hash=crypto.createHash('sha256').update(bodyStr).digest('hex');
  const sig=crypto.sign(null,Buffer.from([ts,recv,method,apiPath,'',hash].join('\n')),priv).toString('hex');
  const reqFile=path.join(tmpDir,'req.json'),resFile=path.join(tmpDir,'res.json');
  const args=['-s','-o',resFile,'-w','%{http_code}','-X',method];
  for(const[k,v]of Object.entries(HEADERS))args.push('-H',`${k}: ${v}`);
  args.push('-H',`X-API-KEY-ID: ${KEY_ID}`,'-H',`X-API-TIMESTAMP: ${ts}`,'-H',`X-API-RECV-WINDOW: ${recv}`,'-H',`X-API-SIGNATURE: ${sig}`);
  if(body){fs.writeFileSync(reqFile,bodyStr);args.push('--data-binary',`@${reqFile}`);}
  args.push(API+apiPath);
  let code='0'; try{code=execFileSync('curl',args,{encoding:'utf8'}).trim();}catch{return{status:0,json:null,text:'curl gagal'};}
  let raw='';try{raw=fs.readFileSync(resFile,'utf8');}catch{}
  let json=null;try{json=JSON.parse(raw);}catch{}
  return{status:parseInt(code,10)||0,json,text:raw.slice(0,400)};
}
function decodeAmount(hiLo,scale){try{let raw;if(typeof hiLo==='string')raw=BigInt(hiLo);else raw=(BigInt(String(hiLo?.hi??'0'))<<64n)|BigInt(String(hiLo?.lo??'0'));return Number(raw)/10**scale;}catch{return NaN;}}
function getSpotConfig(){
  const r=signed('POST','/marketdata.v1.MarketDataService/GetSpotConfig',{});
  if(r.status!==200||!r.json?.pairs)return{ok:false,error:'HTTP '+r.status+' '+r.text};
  const ltc=r.json.pairs.find(p=>pick(p,'symbol')==='LTC-USDT');
  return{ok:true,pairs:r.json.pairs,assets:r.json.assets||[],ltc:{symbolId:Number(pick(ltc,'symbolId','symbol_id')),baseScale:Number(pick(ltc,'baseQuantityScale','base_quantity_scale')),quoteScale:Number(pick(ltc,'quoteQuantityScale','quote_quantity_scale')),stepSize:pick(ltc,'stepSize','step_size')}};
}
function getBalances(cfg){
  const r=signed('POST','/ledger.read.v1.LedgerReadService/GetBalances',{});
  if(r.status!==200||!r.json?.balances)return{ok:false,error:'HTTP '+r.status+' '+r.text};
  const byId={};for(const a of cfg.assets)byId[String(pick(a,'ledgerId','ledger_id'))]=a;
  const out={};
  for(const b of r.json.balances){const id=pick(b,'assetId','asset_id');const a=byId[String(id)];const code=a?pick(a,'asset','assetCode','code'):`id:${id}`;
    out[code]={available:decodeAmount(b.available,18),trading:decodeAmount(b.trading,18)};}
  return{ok:true,balances:out};
}
function orderBody(symbolId,side,sizing,tag,market=true){
  return{order:{symbolId,side,...sizing,feeAsset:'QUOTE',...(market?{marketIoc:{}}:{}),selfTradePreventionMode:'EXPIRE_MAKER',clientOrderId:tag}};
}
async function sellToUsdt(cfg,balances,tagPrefix){
  const priority=Object.keys(balances||{}).filter(c=>c!=='USDT'&&!c.startsWith('t'));const sold=[];
  for(const code of priority){
    const pair=cfg.pairs.find(p=>pick(p,'symbol')===`${code}-USDT`);const bal=balances?.[code]?.available;
    if(!pair||!bal||!(bal>0))continue;
    const baseScale=Number(pick(pair,'baseQuantityScale','base_quantity_scale'));
    const step=parseFloat(pick(pair,'stepSize','step_size')||'0');
    let qty=bal*0.98; if(step>0)qty=Math.floor(qty/step)*step; if(qty<=0)continue;
    const body=orderBody(Number(pick(pair,'symbolId','symbol_id')),'SELL',{baseQtyScaled:String(Math.round(qty*10**baseScale))},`${tagPrefix}-${code.toLowerCase()}`);
    const pv=signed('POST','/orders.v1.OrdersService/PreviewOrder',body);
    if(pv.status!==200||pv.json?.admissible!==true){console.log('sell',code,'preview tolak',pv.status,JSON.stringify(pv.json?.rejection||pv.text).slice(0,120));continue;}
    const cr=signed('POST','/orders.v1.OrdersService/CreateOrder',body);
    if(cr.status===200&&pick(cr.json,'orderId','order_id')){await sleep(5000);sold.push(code);console.log('sold',code,qty);}
  }
  return sold;
}
function getBook(cfg){const r=signed('POST','/orderbook.v1.OrderbookService/GetOrderBook',{symbolId:cfg.ltc.symbolId,depth:5});
  if(r.status!==200||!r.json?.bids?.length||!r.json?.asks?.length)return{ok:false,error:'orderbook HTTP '+r.status};
  return{ok:true,bid:r.json.bids[0],ask:r.json.asks[0]};}
function getOrder(orderId){const r=signed('POST','/orders.v1.OrdersReadService/GetOrder',{orderId:String(orderId)});
  if(r.status!==200||!r.json?.order)return{ok:false,error:'GetOrder HTTP '+r.status};return{ok:true,order:r.json.order};}
async function waitOrder(orderId,timeoutMs){const t0=Date.now();let last=null;
  while(Date.now()-t0<timeoutMs){const g=getOrder(orderId);
    if(g.ok){last=g.order;const st=String(last.status);
      if(st==='FILLED'||st==='4')return{state:'filled',order:last};
      if(st==='CANCELED'||st==='5'||st==='REJECTED'||st==='6')return{state:'terminal',order:last};}
    await sleep(2000);}
  return{state:'timeout',order:last};}
async function makerLeg(cfg,side,qtyScaledWanted,buyUsd,round){
  for(let attempt=1;attempt<=14;attempt++){
    const book=getBook(cfg); if(!book.ok)return{ok:false,error:book.error};
    const bidTicks=BigInt(String(pick(book.bid,'priceTicks','price_ticks'))),askTicks=BigInt(String(pick(book.ask,'priceTicks','price_ticks')));
    let priceTicksBig=side==='BUY'?bidTicks:askTicks;
    if(side==='BUY'&&askTicks-bidTicks>=20000000n)priceTicksBig+=10000000n;
    const priceTicks=String(priceTicksBig),price=Number(priceTicks)/1e9;
    let qtyScaled=qtyScaledWanted;
    if(side==='BUY'){const step=parseFloat(cfg.ltc.stepSize||'0.000001');const qty=Math.floor((buyUsd/price)/step)*step;qtyScaled=String(Math.round(qty*10**cfg.ltc.baseScale));}
    const tag=`email-m${side==='BUY'?'b':'s'}-${Date.now()}-${round}-${attempt}`;
    const body={order:{symbolId:cfg.ltc.symbolId,side,baseQtyScaled:qtyScaled,feeAsset:'QUOTE',limitGtc:{priceTicks,postOnly:true},selfTradePreventionMode:'EXPIRE_MAKER',clientOrderId:tag}};
    const pv=signed('POST','/orders.v1.OrdersService/PreviewOrder',body);
    if(pv.status!==200||pv.json?.admissible!==true){
      const reason=(pv.json?.rejection&&pick(pv.json.rejection,'code'))||pick(pv.json,'message')||('HTTP '+pv.status);
      if(side==='SELL'&&String(reason).includes('INSUFFICIENT')){qtyScaledWanted=String(BigInt(qtyScaledWanted)*95n/100n);await sleep(3000);continue;}
      return{ok:false,step:'preview',error:String(reason)};}
    const cr=signed('POST','/orders.v1.OrdersService/CreateOrder',body);
    const orderId=pick(cr.json,'orderId','order_id');
    if(cr.status!==200||!orderId){await sleep(5000);continue;}
    const w=await waitOrder(orderId,30000);
    const cum=String(pick(w.order,'cumQtyScaled','cum_qty_scaled')||'0');
    if(w.state==='filled'||cum!=='0')return{ok:true,order_id:String(orderId),price,cum_qty_scaled:cum,avg_price_ticks:pick(w.order,'avgPriceTicks','avg_price_ticks')};
    if(w.state==='terminal'){await sleep(3000);continue;}
    signed('POST','/orders.v1.OrdersService/CancelOrder',{orderId:String(orderId),symbolId:cfg.ltc.symbolId});
    const w2=await waitOrder(orderId,180000);
    const cum2=String(pick(w2.order,'cumQtyScaled','cum_qty_scaled')||cum);
    if(w2.state==='filled'||cum2!=='0')return{ok:true,order_id:String(orderId),price,cum_qty_scaled:cum2,avg_price_ticks:pick(w2.order,'avgPriceTicks','avg_price_ticks')};
    if(w2.state==='timeout'){signed('POST','/orders.v1.OrdersService/CancelAllOrders',{requestId:'email-cx-'+Date.now()});await sleep(10000);continue;}
  }
  return{ok:false,error:'attempts exhausted'};
}
async function grind(rounds){
  const cfg=getSpotConfig(); if(!cfg.ok)throw new Error(cfg.error);
  signed('POST','/orders.v1.OrdersService/CancelAllOrders',{requestId:'email-pre-'+Date.now()});await sleep(5000);
  let bal=getBalances(cfg); console.log('balances awal',JSON.stringify(Object.fromEntries(Object.entries(bal.balances).map(([k,v])=>[k,v.available]))));
  await sellToUsdt(cfg,bal.balances,'email-pre');
  bal=getBalances(cfg); let usdt=bal.balances.USDT?.available||0;
  let buyUsd=Math.max(100,Math.min(10000,Math.floor(usdt*0.95/50)*50));
  console.log('grind start USDT',usdt,'buyUsd',buyUsd,'rounds',rounds);
  let volume=0,done=0;
  for(let round=1;round<=rounds;round++){
    if(round%25===0){const bS=getBalances(cfg);await sellToUsdt(cfg,bS.balances,'email-mid'+round);}
    const balR=getBalances(cfg); if(balR.balances?.USDT) buyUsd=Math.max(100,Math.min(10000,Math.floor(balR.balances.USDT.available*0.95/50)*50));
    let buy=await makerLeg(cfg,'BUY',null,buyUsd,round);
    let shrink=0;
    while(!buy.ok&&buy.step==='preview'&&shrink<8){shrink++;
      const b2=getBalances(cfg);await sellToUsdt(cfg,b2.balances,'email-gr'+round);
      buyUsd=Math.max(100,Math.floor(buyUsd*0.85/50)*50);await sleep(5000);
      buy=await makerLeg(cfg,'BUY',null,buyUsd,round);}
    if(!buy.ok){console.log('round',round,'buy gagal',buy.error);signed('POST','/orders.v1.OrdersService/CancelAllOrders',{requestId:'email-rb-'+Date.now()});await sleep(10000);continue;}
    let remaining=BigInt(buy.cum_qty_scaled),sellNotional=0,parts=0;
    while(remaining>57000000n&&parts<10){
      const s=await makerLeg(cfg,'SELL',String(remaining),buyUsd,round);
      if(!s.ok){signed('POST','/orders.v1.OrdersService/CancelAllOrders',{requestId:'email-rs-'+Date.now()});await sleep(5000);
        const b3=getBalances(cfg);await sellToUsdt(cfg,b3.balances,'email-sf'+round);remaining=0n;break;}
      parts++;sellNotional+=(Number(s.cum_qty_scaled)/10**cfg.ltc.baseScale)*((Number(s.avg_price_ticks||0)/1e9)||s.price);
      remaining-=BigInt(s.cum_qty_scaled);}
    const qty=Number(buy.cum_qty_scaled)/10**cfg.ltc.baseScale;
    const buyNotional=qty*((Number(buy.avg_price_ticks||0)/1e9)||buy.price);
    volume+=buyNotional+sellNotional;done++;
    console.log(`round ${round}/${rounds} OK volume_total~$${Math.round(volume)}`);
  }
  const balEnd=getBalances(cfg);
  const vip=signed('GET','/v1/vip/status');
  console.log('SELESAI rounds_ok',done,'volume_est',Math.round(volume),'USDT_end',balEnd.balances.USDT?.available,'vip_volume',vip.json?.settledVolume30dUsd);
}
const mode=process.env.MODE||'test';
if(mode==='test'){
  const vip=signed('GET','/v1/vip/status');console.log('vip',vip.status,vip.json?.settledVolume30dUsd);
  const cfg=getSpotConfig();console.log('cfg',cfg.ok,JSON.stringify(cfg.ltc||cfg.error));
  const bal=getBalances(cfg);console.log('balances',bal.ok,JSON.stringify(Object.fromEntries(Object.entries(bal.balances).map(([k,v])=>[k,v.available]))));
}else if(mode==='claim'){
  const st=signed('GET','/v1/trading/daily-claim');console.log('claim status',st.status,JSON.stringify(st.json||st.text).slice(0,300));
  const cl=signed('POST','/v1/trading/daily-claim/claim',{});console.log('claim',cl.status,JSON.stringify(cl.json||cl.text).slice(0,400));
}else if(mode==='sellall'){
  const cfg=getSpotConfig(); if(!cfg.ok)throw new Error(cfg.error);
  const bal=getBalances(cfg); await sellToUsdt(cfg,bal.balances,'email-sellall');
  const bal2=getBalances(cfg); console.log('sellall selesai USDT',bal2.balances.USDT?.available);
}else if(mode==='grind'){await grind(Number(process.env.ROUNDS||350));}
else if(mode==='email-grind'){
  const deadline=Date.now()+Number(process.env.LOOP_MINUTES||345)*60000;
  while(Date.now()<deadline){
    const st=signed('GET','/v1/trading/daily-claim');console.log('claim status',st.status,JSON.stringify(st.json||st.text).slice(0,200));
    const cl=signed('POST','/v1/trading/daily-claim/claim',{});console.log('claim',cl.status,JSON.stringify(cl.json||cl.text).slice(0,200));
    await grind(Number(process.env.ROUNDS||350));
    console.log('putaran selesai, lanjut putaran berikutnya');
  }
  console.log('SELESAI loop email-grind');
}
fs.rmSync(tmpDir,{recursive:true,force:true});
