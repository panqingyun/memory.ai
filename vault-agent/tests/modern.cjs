const fs=require('node:fs'),c=require('../bin/sdk/package').PureCrypto;
const fixture=fs.readFileSync('bin/sdk/v2.ts','utf8');
const val=name=>fixture.split('export const V2_'+name+' =')[1].split('"')[1];
const data=JSON.parse(fs.readFileSync(0,'utf8')), uk=Buffer.from(val('DECRYPTED_USER_KEY'),'base64');
const kdf=data.pre.kdf===0?{pBKDF2:{iterations:data.pre.kdfIterations}}:{argon2id:{iterations:3,memory:64,parallelism:2}};
const salt='agent@example.invalid', access_token='test.'+Buffer.from(JSON.stringify({sub:crypto.randomUUID()})).toString('base64url')+'.dummy';
data.login={access_token,Key:c.encrypt_user_key_with_master_password(uk,'fake-test-password',salt,kdf),
 UserDecryptionOptions:{masterPasswordUnlock:{salt}},
 AccountKeys:{publicKeyEncryptionKeyPair:{wrappedPrivateKey:val('PRIVATE_KEY'),signedPublicKey:val('SIGNED_PUBLIC_KEY')},
 securityState:{securityState:val('SECURITY_STATE')},signatureKeyPair:{wrappedSigningKey:val('SIGNING_KEY')}}};
const k=c.make_user_key_aes256_cbc_hmac();
const enc=x=>c.symmetric_encrypt_string(x,k);
data.item={id:data.item.id,type:1,name:enc('ai-memory'),key:c.wrap_symmetric_key(k,uk),login:{password:enc(data.token)},fields:[{type:1,name:enc('key'),value:enc(data.temp)}]};
async function run(){
if(data.pre.kdf===1){
 const sdk=require('../bin/sdk/package');
 const client=new sdk.PasswordManagerClient({},null,new sdk.ManagedSettingsClient());
 const map=new Map();
 client.platform().state().register_client_managed_repositories({local_user_data_key_state:{
    get:async k=>map.get(k)??null,list:async()=>[...map.values()],set:async(k,v)=>{map.set(k,v)},setBulk:async a=>{for(const [k,v] of a)map.set(k,v)}}});
 await client.crypto().initialize_user_crypto({userId:crypto.randomUUID(),email:salt,kdfParams:kdf,accountCryptographicState:{V2:{
 private_key:val('PRIVATE_KEY'),signing_key:val('SIGNING_KEY'),security_state:val('SECURITY_STATE'),signed_public_key:val('SIGNED_PUBLIC_KEY')}},
 method:{masterPasswordUnlock:{password:'fake-test-password',master_password_unlock:{kdf,salt,masterKeyWrappedUserKey:data.login.Key}}}});
 const api=client.vault().ciphers();
 const date=new Date().toISOString();
 const view=await api.decrypt({...data.item,collectionIds:[],favorite:false,edit:false,reprompt:0,viewPassword:true,organizationUseTotp:false,creationDate:date,revisionDate:date});
 const {cipher}=await api.encrypt(view);
 if(!cipher.data)throw Error('expected encrypted blob');
 data.item={...cipher,name:null,fields:null,login:null};
}
delete data.temp;
process.stdout.write(JSON.stringify(data));

}
run().catch(()=>{process.exitCode=1});
