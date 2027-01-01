using System.Diagnostics;
using System.IO;

sealed partial class Agent
{
    static string SdkError(string stage)=>stage switch{
        "init"=>"Vault V2 账号密钥验证失败。",
        "lookup"=>"Vault V2 无法解析条目名称，请改用 ID。",
        "missing"=>"请确认个人登录条目名称为 ai-memory。",
        "duplicate"=>"发现多个同名条目，请改用 ID。",
        "field"=>"需要唯一的隐藏字段 key。",
        "password"=>"登录条目的密码字段应填写记忆库令牌。",
        _=>"Vault V2 SDK 无法读取指定条目。"
    };
    static async Task<JsonElement> Exchange(Process proc,object request,CancellationToken ct){
        await proc.StandardInput.WriteLineAsync(JsonSerializer.Serialize(request).AsMemory(),ct);
        var line=await proc.StandardOutput.ReadLineAsync(ct)??throw new Denied("SDK 进程异常退出，请检查 Node.js 和安装包。");
        var result=JsonSerializer.Deserialize<JsonElement>(line);
        if(Optional(result,"error") is string stage)throw new Denied(SdkError(stage));
        return result;
    }
    static Guid Subject(string access){
        var body=access.Split('.' )[1].Replace('-','+').Replace('_','/');
        return Guid.Parse(Field(JsonSerializer.Deserialize<JsonElement>(Convert.FromBase64String(body.PadRight((body.Length+3)/4*4,'='))),"sub"));
    }
    async Task<(Guid,string,string)> Modern(Binding b,JsonElement login,JsonElement pre,string access,string password){
        var request=SdkRequest(b,login,pre,access,password);
        var id=b.Item;
        var row=await Send($"vault/api/ciphers/{id:D}","读取指定条目",token:access);
        if(!PersonalLogin(row)||Guid.Parse(Field(row,"id"))!=id)throw new Denied("需要有效的个人登录条目。");
        object detail;
        if(Optional(row,"data") is {Length:>0} blob && Optional(row,"name")==null){
            detail=new{id,data=blob,key=Optional(row,"key")};
        } else {
            var fields=Prop(row,"fields");
            if(fields.ValueKind!=JsonValueKind.Array)throw new Denied("请添加隐藏字段 key。");
            detail=new{id,name=Field(row,"name"),key=Optional(row,"key"),password=Field(Prop(row,"login"),"password"),
                fields=fields.EnumerateArray().Where(f=>Optional(f,"name")!=null && Prop(f,"type").GetInt32()==1)
                    .Select(f=>new {type=1,name=Field(f,"name"),value=Optional(f,"value")}).ToArray()};
        }
        Stage="解密指定 Vault 条目";
        var secrets=await Worker(new{request,detail});
        return (id,Field(secrets,"raw").Trim(),Field(secrets,"token").Trim());
    }
    static object SdkRequest(Binding b,JsonElement login,JsonElement pre,string access,string password){
        var accounts=Prop(login,"accountKeys");
        var pair=Prop(accounts,"publicKeyEncryptionKeyPair");
        var signing=Prop(accounts,"signatureKeyPair");
        var security=Prop(accounts,"securityState");
        var unlock=Prop(Prop(login,"userDecryptionOptions"),"masterPasswordUnlock");
        var n=Prop(pre,"kdfIterations").GetInt32();
        object kdf=Prop(pre,"kdf").GetInt32()==0 ? new {pBKDF2=new {iterations=n}} :
            new {argon2id=new {iterations=n,memory=Prop(pre,"kdfMemory").GetInt32(),parallelism=Prop(pre,"kdfParallelism").GetInt32()}};
        return new {
            userId=Subject(access),email=b.Email.Trim().ToLowerInvariant(),kdfParams=kdf,
            accountCryptographicState=new {V2=new {
                private_key=Field(pair,"wrappedPrivateKey"),signed_public_key=Field(pair,"signedPublicKey"),
                signing_key=Field(signing,"wrappedSigningKey"),security_state=Field(security,"securityState")}},
            method=new {masterPasswordUnlock=new {password,master_password_unlock=new{
                kdf,masterKeyWrappedUserKey=Field(login,"key"),salt=Field(unlock,"salt")}}}
        };
    }
    static async Task<JsonElement> Worker(object message){
        var dir=AppContext.BaseDirectory;
        string node=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"nodejs","node.exe");
        if(!File.Exists(node))throw new Denied("需要在 Program Files 安装 Node.js 24。");
        var info=new ProcessStartInfo(node){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=dir,
            RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
            StandardInputEncoding=new UTF8Encoding(false),StandardOutputEncoding=Encoding.UTF8};
        info.Environment.Clear();
        info.Environment["SystemRoot"]=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        info.ArgumentList.Add("--permission");
        info.ArgumentList.Add("--allow-fs-read="+Path.TrimEndingDirectorySeparator(dir));
        info.ArgumentList.Add(Path.Combine(dir,"vault-sdk.cjs"));
        using var proc=Process.Start(info)??throw new Denied("SDK 启动失败。");
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(75));
        var ct=timeout.Token;
        try{
            _=proc.StandardError.BaseStream.CopyToAsync(Stream.Null,ct);
            var secrets=await Exchange(proc,message,ct);
            proc.StandardInput.Close();
            await proc.WaitForExitAsync(ct);
            if(proc.ExitCode!=0)throw new Denied("SDK 执行失败。");
            return secrets;
        } finally { if(!proc.HasExited)proc.Kill(); }
    }
}
