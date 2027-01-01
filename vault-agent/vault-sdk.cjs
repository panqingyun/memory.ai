"use strict";
// Offline SDK worker. Private stdin/stdout belong to the parent only.
const sdk = require("./bitwarden_wasm_internal.js");
const readline = require("node:readline");
globalThis.fetch = async () => { throw Error("offline"); };
const send = obj => process.stdout.write(JSON.stringify(obj)+"\n");
let stage="init";
function repository() {
  const db=new Map();
  return {
    get:async k=>db.get(k)??null,list:async()=>[...db.values()],
    set:async(k,v)=>{db.set(k,v)},setBulk:async a=>{for(const [k,v] of a)db.set(k,v)},
    remove:async k=>{db.delete(k)},removeBulk:async keys=>{for(const k of keys)db.delete(k)},
    removeAll:async()=>db.clear()
  };
}
async function run(){
  const client=new sdk.PasswordManagerClient({},null,new sdk.ManagedSettingsClient());
  client.platform().state().register_client_managed_repositories({local_user_data_key_state:repository()});
  const input=readline.createInterface({input:process.stdin,terminal:false,crlfDelay:Infinity});
  const messages=input[Symbol.asyncIterator]();
  const receive=async()=>JSON.parse((await messages.next()).value);
  const init=await receive();
  if(init.registration){
    stage="registration";
    const {email,password,verification}=init.registration;
    // Capture the official SDK's registration body. Only the host makes HTTPS requests.
    globalThis.fetch=async req=>{
      if(req.method!=="POST" || new URL(req.url).pathname!=="/accounts/register/finish")throw Error();
      const body=await req.json();
      if(body.email!==email || !body.accountKeys || !body.masterPasswordAuthentication ||
         !body.masterPasswordUnlock || body.masterPassword || body.password)throw Error();
      process.stdout.write(JSON.stringify({body})+"\n",()=>process.exit(0));
      return new Promise(()=>{});
    };
    await client.auth().registration().post_keys_for_user_password_registration({
      email,salt:email,master_password:password,email_verification_token:verification});
    throw Error();
  }
  await client.crypto().initialize_user_crypto(init.request);
  const api=client.vault().ciphers();
  if(init.create){
    stage="create";
    const {username,token,raw}=init.create;
    const now=new Date().toISOString();
    const result=await api.encrypt({type:1,name:"ai-memory",collectionIds:[],favorite:false,
      reprompt:0,viewPassword:true,edit:true,organizationUseTotp:false,creationDate:now,revisionDate:now,
      login:{username,password:token},fields:[{name:"key",value:raw,type:1}]});
    const {data,key}=result.cipher;
    if(!data||!key)throw Error();
    send({body:{type:1,key,data,encryptedFor:result.encryptedFor,encryptedByKeyId:result.encryptedByKeyId,
      favorite:false,reprompt:0}});
    input.close();return;
  }
  stage="item";
  const row=init.detail;
  const date="2026-01-01T00:00:00Z";
  const item=await api.decrypt({id:row.id,key:row.key??undefined,collectionIds:[],
      favorite:false,type:1,edit:false,reprompt:0,viewPassword:true,organizationUseTotp:false,
      creationDate:date,revisionDate:date,...(row.data?{data:row.data}:
        {name:row.name,login:{password:row.password},fields:row.fields})});
  if(item.partial)throw Error();
  if(item.name!=="ai-memory"){stage="missing";throw Error();}
  const fields=(item.fields??[]).filter(f=>f.name==="key");
  if(fields.length!==1||fields[0].type!==1||!fields[0].value){stage="field";throw Error();}
  if(!item.login?.password){stage="password";throw Error();}
  send({token:item.login.password,raw:fields[0].value});
  input.close();
}
run().catch(()=>{send({error:stage});process.exitCode=1;process.stdin.destroy()});
