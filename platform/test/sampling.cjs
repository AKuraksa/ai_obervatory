const assert=require('node:assert/strict');
// Deterministic phase sweep. Does not launch or inspect processes.
for(const interval of [10,1800])for(const duration of [2,5,15,30]){
 let hits=0;
 for(let ms=0;ms<interval*1000;ms++)if(ms<duration*1000)hits++;
 const fraction=hits/(interval*1000);
 assert.equal(fraction,Math.min(1,duration/interval));
 console.log({interval,duration,percent:100*fraction});
}
