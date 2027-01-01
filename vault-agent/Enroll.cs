using System.Net.Http.Json;
using System.IO;

sealed partial class Agent
{
    static string RandomSecret()=>Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+','-').Replace('/','_');
    static string Account(Guid id)=>"fa"+Convert.ToHexString(SHA256.HashData(id.ToByteArray()))[..30].ToLowerInvariant();

    async Task RegisterVault(string email,string password){
        if(password.Length<12)throw new Denied("新主密码至少需要 12 个字符。");
        var challenge=await Send("vault/identity/accounts/register/send-verification-email","检查邀请资格",JsonContent.Create(new{email}));
        var verification=Field(challenge,"verification");
        Stage="生成 Vault 账号密钥";
        var result=await Worker(new{registration=new{email,password,verification}});
        await Send("vault/identity/accounts/register/finish","注册 Vault",JsonContent.Create(Prop(result,"body")));
    }

    async Task<int> VerifyHistory(string token,byte[] key){
        int offset=0;
        while(true){
            var page=await Send($"memory/api/entries?limit=200&offset={offset}&history=1","检查历史记忆",token:token);
            var total=Prop(page,"total").GetInt32();
            var items=Prop(page,"items");
            foreach(var row in items.EnumerateArray()){
                _=Decrypt(row,key);
                offset++;
            }
            if(offset==total)return total;
            if(offset>total||items.GetArrayLength()==0)throw new Denied("历史记录列表不完整，请稍后重试。");
        }
    }

    // Called only from the interactive setup window. Never reachable via a skill request.
    public async Task<Binding> Enroll(Binding input,string password,string otp,bool register,
        string? session,string? existingKey,Action<Binding> checkpoint,bool resumeNew=false){
        var b=input with {Email=input.Email.Trim().ToLowerInvariant()};
        bool migration=session!=null;
        if(register && b.Item==Guid.Empty)await RegisterVault(b.Email,password);
        var (login,pre,access)=await Login(b,password,otp);
        if(Prop(login,"accountKeys") is not {ValueKind:JsonValueKind.Object} keys ||
            Prop(keys,"signatureKeyPair").ValueKind!=JsonValueKind.Object)
            throw new Denied("当前账号未启用 Vault V2，请先在官方客户端完成升级。");
        string username=Account(Subject(access));
        var key=new byte[32];
        string? tokenId=null;
        bool saved=false;
        try{
            string token;
            if(b.Item==Guid.Empty){
                if(migration){
                    if(!Convert.TryFromBase64String(existingKey??"",key,out var count)||count!=32)
                        throw new Denied("原记忆库密钥格式错误。");
                    var me=await Send("memory/api/me","核对原账号",token:session);
                    username=Field(Prop(me,"user"),"username");
                    var verified=await VerifyHistory(session!,key);
                    if(verified==0)throw new Denied("旧库没有可验证记录，已停止迁移。");
                    var issued=await Send("memory/api/tokens","签发独立令牌",JsonContent.Create(new{label="Vault Agent"}),session);
                    tokenId=Field(issued,"id");
                    token=Field(issued,"token");
                } else {
                    RandomNumberGenerator.Fill(key);
                    token=RandomSecret();
                    await Send("memory/api/account/check","检查新账号",JsonContent.Create(new{username}));
                }
                Stage="在本机加密记忆库凭据";
                var encrypted=await Worker(new{request=SdkRequest(b,login,pre,access,password),
                    create=new{username,token,raw=Convert.ToBase64String(key)}});
                var row=await Send("vault/api/ciphers","保存加密条目",JsonContent.Create(Prop(encrypted,"body")),access);
                b=b with {Item=Guid.Parse(Field(row,"id"))};
                Stage="保存待验证条目 ID";
                checkpoint(b);
                saved=true;
            } else {
                token="";
            }
            var (_,raw,back)=await Modern(b,login,pre,access,password);
            if(token.Length!=0 && (back!=token||raw!=Convert.ToBase64String(key)))
                throw new Denied("保存后的凭据与原始数据不一致。");
            if(!Convert.TryFromBase64String(raw,key,out var len)||len!=32)throw new Denied("Vault 中的密钥格式无效。");
            if(!migration && (input.Item==Guid.Empty||resumeNew)){
                await Send("memory/api/account/activate","初始化记忆库",JsonContent.Create(new{username}),back);
            }
            var profile=await Send("memory/api/me","验证记忆库身份",token:back);
            if(input.Item==Guid.Empty && Field(Prop(profile,"user"),"username")!=username)
                throw new Denied("记忆库身份不一致，未绑定。");
            var total=await VerifyHistory(back,key);
            if(migration && total==0)throw new Denied("原记忆库校验未通过。");
            return b;
        }catch{
            if(!saved && tokenId!=null){
                try{await Send("memory/api/tokens/revoke","撤销本次未保存的令牌",JsonContent.Create(new{id=tokenId}),session);}
                catch{throw new Denied("保存失败，无法确认新令牌已撤销。请在记忆库检查本次新增的令牌。");}
            }
            throw;
        }finally{CryptographicOperations.ZeroMemory(key);}
    }
}
