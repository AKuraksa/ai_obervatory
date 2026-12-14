function metadata(file){
 const mime=file.type;
 const map={'application/pdf':'pdf','text/plain':'document','text/csv':'spreadsheet','application/json':'structured','application/xml':'structured','application/zip':'archive','application/gzip':'archive','text/javascript':'source','application/javascript':'source','text/x-python':'source','application/msword':'document','application/vnd.ms-powerpoint':'presentation','application/vnd.ms-excel':'spreadsheet'};
 const type=!mime?'unknown':Object.hasOwn(map,mime)?map[mime]:
 ['audio','video','image'].find(k=>mime.startsWith(k+'/'))||
 (mime==='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'?'spreadsheet':
 mime==='application/vnd.openxmlformats-officedocument.presentationml.presentation'?'presentation':
 mime==='application/vnd.openxmlformats-officedocument.wordprocessingml.document'?'document':'other');
 const n=file.size;
 const size=!Number.isSafeInteger(n)||n<0?'unknown':n<102400?'lt100k':n<1048576?'lt1m':n<10485760?'lt10m':n<104857600?'lt100m':'ge100m';
 return {type,size};
}
function batch(list,source){
 if(!list||!['picker','drop','adapter_submit'].includes(source))return [];
 const attempt=source==='adapter_submit';
 return Array.from({length:Math.min(16,list.length)},(_,i)=>({kind:'file',source,...metadata(list[i]),state:attempt?'attempted':source==='drop'?'dropped':'selected',outcome:'unknown',confidence:attempt?'inferred':'observed'}));
}
if(typeof module!=='undefined')module.exports={metadata,batch};
