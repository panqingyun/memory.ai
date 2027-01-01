global using System.Net.Http;
global using System.Text;
global using System.Text.Json;
global using System.Security.Cryptography;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Konscious.Security.Cryptography;

record Binding(string Email, Guid Item, Guid Device);
sealed class Denied(string message) : Exception(message);
sealed partial class Agent(HttpClient http)
{
    public string Stage {get;private set;}="初始化";
    const string Origin = "https://memory.net.ai/";
    static byte[] Bytes(string value) => Encoding.UTF8.GetBytes(value);
    static string Text(byte[] value) => new UTF8Encoding(false,true).GetString(value);
    static JsonElement Prop(JsonElement obj, string name) =>
        obj.EnumerateObject().FirstOrDefault(p => name.Equals(p.Name, StringComparison.OrdinalIgnoreCase)).Value;
    static string? Optional(JsonElement obj, string name) =>
        Prop(obj,name) is { ValueKind: JsonValueKind.String } p ? p.GetString() : null;
    static string Field(JsonElement obj, string name) => Optional(obj,name) ?? throw new Denied($"服务响应中缺少字段 {name}，或字段类型不正确。");
    async Task<JsonElement> Send(string path, string stage, HttpContent? body=null, string? token=null)
    {
        Stage=stage;
        if(body!=null)await body.LoadIntoBufferAsync();
        using var req = new HttpRequestMessage(body == null ? HttpMethod.Get : HttpMethod.Post, Origin+path){Content=body};
        if(path.StartsWith("vault/",StringComparison.Ordinal)){
            var version=typeof(Agent).Assembly.GetName().Version!.ToString(3);
            req.Headers.Add("Bitwarden-Client-Version",version);
            req.Headers.UserAgent.ParseAdd("VaultAgent/"+version);
        }
        else req.Headers.UserAgent.ParseAdd("VaultAgent/2026.12.27");
        req.Headers.Accept.ParseAdd("application/json");
        if(token!=null) req.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
        using var res = await http.SendAsync(req);
        if(path=="vault/identity/connect/token" && (int)res.StatusCode==400){
            try{
                var err=JsonSerializer.Deserialize<JsonElement>(await res.Content.ReadAsByteArrayAsync());
                if(Prop(err,"TwoFactorProviders").ValueKind==JsonValueKind.Array)
                    throw new Denied("Vault 需要二步验证。支持验证器 TOTP，其他方式暂不支持。");
                var description=Optional(err,"error_description")??"";
                throw new Denied(Optional(err,"error") switch{
                    "version_header_missing"=>"Vault 未收到客户端版本号。",
                    "invalid_client_version"=>"账号要求新版 Vault 加密协议，当前代理尚不兼容。",
                    _ when description.Contains("Username or password",StringComparison.OrdinalIgnoreCase)=>"Vault 邮箱或主密码不匹配。",
                    _ when description.Contains("verify your email",StringComparison.OrdinalIgnoreCase)=>"请先验证 Vault 邮箱。",
                    _ when description.Contains("two factor",StringComparison.OrdinalIgnoreCase)=>"Vault 需要二步验证，或动态验证码无效。",
                    _=>"Vault 拒绝登录 (HTTP 400)，请检查账号及验证方式。"
                });
            }catch(JsonException){}
        }
        if(!res.IsSuccessStatusCode) throw new Denied($"{stage}失败 (HTTP {(int)res.StatusCode})。请检查网络、账号、验证方式或条目。");
        var bytes=await res.Content.ReadAsByteArrayAsync();
        if(path.EndsWith("/send-verification-email")){
            if(bytes.Length==0)throw new Denied("请在收到验证邮件后按邮件完成注册，再使用已有 Vault 账号初始化。");
            return JsonSerializer.SerializeToElement(new{verification=JsonSerializer.Deserialize<string>(bytes)});
        }
        if(path.EndsWith("/register/finish"))return JsonSerializer.SerializeToElement(new{ok=true});
        try {return ParseObject(bytes);}
        catch(JsonException){throw new Denied($"{stage}返回的内容不是有效 JSON，请检查服务地址或代理。");}
    }

    static byte[] Master(JsonElement pre, string email, byte[] password)
    {
        int n=Prop(pre,"kdfIterations").GetInt32();
        switch(Prop(pre,"kdf").GetInt32()){
            case 0 when n is >= 5000 and <= 2000000:
                return Rfc2898DeriveBytes.Pbkdf2(password,Bytes(email),n,HashAlgorithmName.SHA256,32);
            case 1 when n is >= 1 and <= 10:
                int m=Prop(pre,"kdfMemory").GetInt32(), p=Prop(pre,"kdfParallelism").GetInt32();
                if(m is < 8 or > 512 || p is < 1 or > 16) break;
                using(var argon=new Argon2id(password){Salt=SHA256.HashData(Bytes(email)),Iterations=n,MemorySize=m*1024,DegreeOfParallelism=p})
                    return argon.GetBytes(32);
        }
        throw new Denied("暂不支持此账号的 KDF 参数。");
    }
    // Bitwarden type 2. Authenticate the complete IV and ciphertext before decrypting.
    static byte[] Open(string value,byte[] key)
    {
        if(key.Length!=64 || !value.StartsWith("2.",StringComparison.Ordinal)) throw new Denied("仅支持带认证的 Bitwarden 类型 2。");
        var parts=value[2..].Split('|').Select(Convert.FromBase64String).ToArray();
        if(parts.Length!=3 || parts[0].Length!=16 ||
           !CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(key[32..],parts[0].Concat(parts[1]).ToArray()),parts[2]))
            throw new Denied("Vault 数据认证失败。");
        using var aes=Aes.Create();
        aes.Key=key[..32];
        return aes.DecryptCbc(parts[1],parts[0]);
    }
    public Guid VerifiedItem { get; private set; }
    static bool PersonalLogin(JsonElement c) =>
        Prop(c,"type").GetInt32()==1 &&
        Prop(c,"organizationId").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined &&
        Prop(c,"deletedDate").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined;

    async Task<(JsonElement,JsonElement,string)> Login(Binding binding,string password,string otp){
        string email=binding.Email.Trim().ToLowerInvariant();
        var pre=await Send("vault/identity/accounts/prelogin","获取登录参数",JsonContent.Create(new { email }));
        byte[] pw=Bytes(password), master=[];
        try {
            master=Master(pre,email,pw);

            var form=new Dictionary<string,string>{
                ["username"]=email,["password"]=Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(master,pw,1,HashAlgorithmName.SHA256,32)),
                ["grant_type"]="password",["scope"]="api offline_access",["client_id"]="desktop",
                ["deviceType"]="6",["deviceIdentifier"]=binding.Device.ToString(),["deviceName"]="Vault Agent"
            };
            if(otp.Length>0){form["twoFactorProvider"]="0";form["twoFactorToken"]=otp;form["twoFactorRemember"]="0";}
            var login=await Send("vault/identity/connect/token","Vault 登录",new FormUrlEncodedContent(form));
            return (login,pre,Field(login,"access_token"));
        } finally {CryptographicOperations.ZeroMemory(pw);CryptographicOperations.ZeroMemory(master);}
    }

    public async Task<string> Run(Binding binding,string password,string otp,Operation op)
    {
        op.Validate();
        if(binding.Item==Guid.Empty) throw new Denied("需要指定条目 ID。");
        var (login,pre,access)=await Login(binding,password,otp);
        byte[] stretch=new byte[64], user=[], item=[], key=[];
        try{
            Guid id;
            string raw,token;
            if(Prop(login,"accountKeys") is {ValueKind:JsonValueKind.Object} keys && Prop(keys,"signatureKeyPair").ValueKind==JsonValueKind.Object){
                (id,raw,token)=await Modern(binding,login,pre,access,password);
            } else {
            var oldPw=Bytes(password);
            var oldMaster=Master(pre,binding.Email.Trim().ToLowerInvariant(),oldPw);
            try{
                HKDF.Expand(HashAlgorithmName.SHA256,oldMaster,stretch.AsSpan(0,32),"enc"u8);
                HKDF.Expand(HashAlgorithmName.SHA256,oldMaster,stretch.AsSpan(32),"mac"u8);
            } finally {CryptographicOperations.ZeroMemory(oldMaster);CryptographicOperations.ZeroMemory(oldPw);}
            user=Open(Field(login,"Key"),stretch);
            id=binding.Item;
            var c=await Send($"vault/api/ciphers/{id:D}","读取指定条目",token:access);
            if(Guid.Parse(Field(c,"id"))!=id || !PersonalLogin(c))
                throw new Denied("只允许指定的有效个人登录条目。");
            item=Optional(c,"key") is {Length:>0} wrapped ? Open(wrapped,user) : user;
            string Read(JsonElement obj,string name)=>Text(Open(Field(obj,name),item));
            if(Read(c,"name")!="ai-memory") throw new Denied("条目名称必须为 ai-memory。");
            var fields=Prop(c,"fields");
            if(fields.ValueKind!=JsonValueKind.Array) throw new Denied("请添加隐藏字段 key。");
            var matches=fields.EnumerateArray().Where(f=>Read(f,"name")=="key").ToArray();
            if(matches.Length!=1 || Prop(matches[0],"type").GetInt32()!=1) throw new Denied("需要唯一的隐藏字段 key。");
            raw=Read(matches[0],"value").Trim();
            token=Read(Prop(c,"login"),"password").Trim();
            }
            key=new byte[32];
            if(!Convert.TryFromBase64String(raw,key,out var length) || length!=32) throw new Denied("隐藏字段 key 需填 32 字节密钥的 Base64 文本。");


            if(key.Length!=32 || token.Length<12 || token.Any(char.IsWhiteSpace)) throw new Denied("记忆库凭据格式错误。");
            var output=await Memory(op,key,token,[raw,Convert.ToBase64String(key),token,password,access]);
            VerifiedItem=id;
            return output;
        } finally {
            foreach(var buf in new[]{stretch,user,item,key}) CryptographicOperations.ZeroMemory(buf);
        }
    }

    static byte[] Aad(string id)=>Bytes("memory-hub:entry:v1:"+id);
    static JsonElement ParseObject(ReadOnlySpan<byte> json){
        if(json.StartsWith(Encoding.UTF8.Preamble))json=json[Encoding.UTF8.Preamble.Length..];
        var obj=JsonSerializer.Deserialize<JsonElement>(json);
        if(obj.ValueKind!=JsonValueKind.Object)throw new JsonException();
        return obj;
    }
    static string[] Metadata(JsonElement data,string field){
        var value=Prop(data,field);
        if(value.ValueKind==JsonValueKind.String)return [value.GetString()!];
        if(value.ValueKind!=JsonValueKind.Array)return [];
        return value.EnumerateArray().Where(x=>x.ValueKind==JsonValueKind.String).Select(x=>x.GetString()!).ToArray();
    }
    Entry Decrypt(JsonElement row,byte[] key)
    {
        Stage="检查记忆密文格式";
        var id=Field(row,"id");
        var enc=Prop(row,"enc");
        if(enc.ValueKind!=JsonValueKind.Object)throw new Denied("此条记忆没有加密数据，无法验证密钥。");
        if(!Guid.TryParse(id,out _) || Prop(enc,"v").ToString()!="1" || Field(enc,"alg")!="AES-256-GCM")
            throw new Denied("记忆格式错误。");
        var ct=Convert.FromBase64String(Field(enc,"ct"));
        var nonce=Convert.FromBase64String(Field(enc,"nonce"));
        if(ct.Length<16||nonce.Length!=12)throw new Denied("记忆密文长度不正确。");
        byte[] plain=new byte[ct.Length-16];
        using var aes=new AesGcm(key,16);
        try{
            Stage="验证记忆密钥";
            aes.Decrypt(nonce,ct.AsSpan(0,plain.Length),ct.AsSpan(plain.Length),plain,Aad(id));
            Stage="解析已解密的记忆";
            var obj=ParseObject(plain);
            var data=new Content(Optional(obj,"topic")??"",Field(obj,"body"),Optional(obj,"kind")??"fact",
                Metadata(obj,"tags"),Metadata(obj,"projects"),Metadata(obj,"sources"));
            return new Entry(id,Optional(row,"created_at"),data);
        } finally {CryptographicOperations.ZeroMemory(plain);}
    }
    async Task<string> Memory(Operation op,byte[] key,string token,string[] secrets)
    {
        if(op.action=="remember"){
            // Confirm the key before appending an envelope to an existing library.
            var check=await Send("memory/api/latest?n=1","检查密钥",token:token);
            if(Prop(check,"items").GetArrayLength()>0)_=Decrypt(Prop(check,"items")[0],key);
            else {
                var profile=await Send("memory/api/me","确认首次写入",token:token);
                if(Prop(Prop(profile,"stats"),"entries").GetInt32()!=0)throw new Denied("未能验证现有记录。");
            }
            string id=Guid.NewGuid().ToString();
            byte[] nonce=RandomNumberGenerator.GetBytes(12), plain=JsonSerializer.SerializeToUtf8Bytes(op.content);
            byte[] ct=new byte[plain.Length+16];
            using var aes=new AesGcm(key,16);
            aes.Encrypt(nonce,plain,ct.AsSpan(0,plain.Length),ct.AsSpan(plain.Length),Aad(id));
            CryptographicOperations.ZeroMemory(plain);
            var packet=new {id,enc=new {v=1,alg="AES-256-GCM",nonce,ct},op.supersedes};
            var ack=await Send("memory/api/remember","追加记忆",JsonContent.Create(packet),token);
            if(Field(ack,"id")!=id) throw new Denied("未确认写入，请先查询再决定是否重试。");
            return JsonSerializer.Serialize(new {id});
        }
        int offset=0;
        var rows=new List<Entry>();
        bool search=op.action=="search";
        do{
            var path=search ? $"entries?limit=500&offset={offset}&history={(op.history?1:0)}" : $"latest?n={(op.action=="verify"?1:op.limit)}";
            var page=await Send("memory/api/"+path,"读取记忆",token:token);
            var items=Prop(page,"items");
            if(items.ValueKind!=JsonValueKind.Array) throw new Denied("记忆服务未返回记录列表。");
            foreach(var row in items.EnumerateArray()){
                var entry=Decrypt(row,key);
                if(op.action=="verify") return "{\"verified\":true}";
                if(!search || entry.Matches(op)) rows.Add(entry);
            }
            offset+=items.GetArrayLength();
            if(!search || items.GetArrayLength()==0 || offset>=Prop(page,"total").GetInt32()) break;
        }while(offset<100000);
        if(op.action=="verify"){
            var profile=await Send("memory/api/me","核对空库",token:token);
            if(Prop(Prop(profile,"stats"),"entries").GetInt32()!=0)throw new Denied("无法校验现有记录。");
            return "{\"verified\":true,\"empty\":true}";
        }
        if(search) rows.Reverse();
        var result=rows.Take(op.limit).ToArray();
        foreach(var row in result)
            foreach(var field in row.Strings())
                if(secrets.Any(secret=>field.Contains(secret,StringComparison.Ordinal))) throw new Denied("结果含敏感凭据，已拦截。");
        return JsonSerializer.Serialize(new {items=result});
    }
}

record Content(string topic,string body,string kind,string[]? tags=null,string[]? projects=null,string[]? sources=null);
record Entry(string id,string? created_at,Content content)
{
    public IEnumerable<string> Strings()=>[id,created_at??"",content.topic,content.body,content.kind,..content.tags??[],..content.projects??[],..content.sources??[]];
    public bool Matches(Operation op)=>(op.project==null || (content.projects??[]).Contains(op.project,StringComparer.OrdinalIgnoreCase))
        && Strings().Any(s=>s.Contains(op.query!,StringComparison.OrdinalIgnoreCase));
}
record Operation(string action,int limit=8,string? query=null,string? project=null,bool history=false,Content? content=null,string? supersedes=null)
{
    public void Validate(){
        if(limit is <1 or >100 || action is not ("verify" or "latest" or "search" or "remember")
            || (action=="search" && string.IsNullOrWhiteSpace(query))
            || (action=="remember" && (content==null || string.IsNullOrWhiteSpace(content.topic) || string.IsNullOrWhiteSpace(content.body)
                || content.kind is not ("fact" or "decision" or "preference" or "progress" or "hypothesis" or "correction")
                || (content.kind=="correction" && supersedes==null) || (supersedes!=null && !Guid.TryParse(supersedes,out _)))))
            throw new Denied("无效的操作参数。");
    }
}



static class ItemLink
{
    public static Guid[] Parse(string text){
        var link=text.Trim();
        if(Guid.TryParse(link,out var single) && single!=Guid.Empty)return [single];
        if(!Uri.TryCreate(link,UriKind.Absolute,out var url) || url.Scheme!="https" ||
            url.Host!="memory.net.ai" || !url.AbsolutePath.StartsWith("/vault/") || !url.IsDefaultPort || url.UserInfo.Length!=0)return [];
        for(int i=0;i<2;i++)link=Uri.UnescapeDataString(link);
        const string uuid=@"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}";
        var named=System.Text.RegularExpressions.Regex.Matches(link,@"(?i)(?:[?&#](?:itemnrId|itemId|cipherId|vaultItemId)=|/(?:item|items|cipher|ciphers)/)("+uuid+")")
            .Select(m=>Guid.Parse(m.Groups[1].Value)).Distinct().ToArray();
        return named.Where(x=>x!=Guid.Empty).ToArray();
    }
}
