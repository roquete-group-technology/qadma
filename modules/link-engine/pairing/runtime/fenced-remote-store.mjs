// Prototype journal adapter. api must enforce ownership+route+revision atomically
// in durable server storage. A client-side verify-before-write is insufficient.
// No credentials, networking, schema creation or authority release here.
export class FencedRemoteStore {
 constructor({api,context}){if(typeof api!=='function'||!context?.owner||!context?.account||!Number.isSafeInteger(context.fence))throw Error('remote_store_dependencies');this.api=api;this.context=Object.freeze({...context});this.tail=Promise.resolve();this.closed=false;this.closing=false;}
 async read(id){const r=await this.api('read',{...this.context,id});if(!r||!Number.isSafeInteger(r.revision)||r.revision<0||((r.revision===0)!==(r.record===null))||(r.record!==null&&r.record.id!==id))throw Error('invalid_durable_read');return structuredClone(r);}
 async get(id){if(this.failed)throw Error('durable_store_review_required',{cause:this.failure});if(this.closed||this.closing)throw Error('store_closed');return (await this.read(id)).record??undefined;}
 transaction(fn){if(this.failed)return Promise.reject(Error('durable_store_review_required',{cause:this.failure}));if(this.closed||this.closing)return Promise.reject(Error('store_closed'));
  const operation=this.tail.then(async()=>{if(this.failed)throw Error('durable_store_review_required',{cause:this.failure});const versions=new Map();return fn({get:async id=>{const r=await this.read(id);versions.set(id,r.revision);return r.record??undefined;},put:async record=>{if(!versions.has(record?.id))throw Error('read_before_cas_required');const expected=versions.get(record.id);const r=await this.api('write',{...this.context,id:record.id,expected,record:structuredClone(record)});if(r?.revision!==expected+1)throw Error('durable_write_unconfirmed');versions.set(record.id,r.revision);}});});
  this.tail=operation.catch(error=>{this.failed=true;this.failure??=error;});return operation;
 }
 async close(){if(this.closed)return;if(this.closePromise)return this.closePromise;this.closing=true;this.closePromise=(async()=>{await this.tail;if(this.failed)throw Error('durable_store_review_required',{cause:this.failure});this.closed=true;})();return this.closePromise;}
}

