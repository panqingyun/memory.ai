using System.Net.Http.Json;
using System.Net.Http.Headers;

static class Integration
{
    sealed class LocalOnly(string port):DelegatingHandler(new HttpClientHandler{UseProxy=false,AllowAutoRedirect=false}) {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req,CancellationToken ct){
            var u=req.RequestUri!;
            if(u.Host!="memory.net.ai" || u.Scheme!="https")throw new Exception("destination");
            bool vault=u.AbsolutePath.StartsWith("/vault/");
            if(!vault&&!u.AbsolutePath.StartsWith("/memory/"))throw new Exception("unexpected");
            if(u.AbsolutePath=="/vault/api/ciphers"&&req.Method!=HttpMethod.Post)throw new Exception("list forbidden");
            string path=vault?u.PathAndQuery:u.PathAndQuery[7..];
            req.RequestUri=new Uri("http://127.0.0.1:"+(vault?"19872":port)+path);
            var res=await base.SendAsync(req,ct);
            Console.WriteLine($"{req.Method} {(path.Contains("/ciphers/")?"/ciphers/:id":path.Split('?')[0])} {(int)res.StatusCode}");
            return res;
        }
    }
    public static async Task Run(string port){
        using var http=new HttpClient(new LocalOnly(port)){Timeout=TimeSpan.FromSeconds(40)};
        var agent=new Agent(http);
        var b=new Binding(Guid.NewGuid().ToString("N")+"@example.org",Guid.Empty,Guid.NewGuid());
        var pw=Convert.ToBase64String(RandomNumberGenerator.GetBytes(30));
        try{
            Binding? saved=null;
            if(Environment.GetEnvironmentVariable("IT_DEBUG")!=null){await Migration(http,agent,b,pw);return;}
            var bound=await agent.Enroll(b,pw,"",true,null,null,x=>saved=x);
            if(saved!=bound||bound.Item==Guid.Empty)throw new Exception("binding");
            if(Environment.GetEnvironmentVariable("IT_FAST")!=null){await Migration(http,agent,b,pw);return;}
            await agent.Run(bound,pw,"",new Operation("verify"));
            await agent.Run(bound,pw,"",new Operation("remember",content:new Content("integration","fresh-data","fact")));
            if(!(await agent.Run(bound,pw,"",new Operation("latest"))).Contains("fresh-data"))throw new Exception("empty");
            Console.WriteLine("PASS unified");
            await Migration(http,agent,b,pw);
        }catch(Exception ex){
            Console.WriteLine(ex.StackTrace); if(ex is HttpRequestException he)Console.WriteLine(he.HttpRequestError+" "+he.InnerException?.GetType().Name+" "+he.StatusCode); Console.WriteLine(agent.Stage+" "+ex.GetType().Name+(ex is Denied?" "+ex.Message:""));
            Environment.ExitCode=1;
        }
    }
    static async Task Migration(HttpClient http,Agent agent,Binding b,string pw){
        const string root="https://memory.net.ai/memory/api/";
        var body=JsonContent.Create(new{username="existing",password=Guid.NewGuid().ToString()});await body.LoadIntoBufferAsync();var r=await http.PostAsync(root+"register",body);
        var token=(await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
        byte[] key=RandomNumberGenerator.GetBytes(32);
        string? prev=null;
        for(int i=0;i<3;i++){
            var id=Guid.NewGuid().ToString();
            var nonce=RandomNumberGenerator.GetBytes(12);
            var plain=JsonSerializer.SerializeToUtf8Bytes(new{topic="previous",body="old-data"+i,kind="fact"});
            var ct=new byte[plain.Length+16];
            using var aes=new AesGcm(key,16);
            aes.Encrypt(nonce,plain,ct.AsSpan(0,plain.Length),ct.AsSpan(plain.Length),Encoding.UTF8.GetBytes("memory-hub:entry:v1:"+id));
            using var req=new HttpRequestMessage(HttpMethod.Post,root+"remember"){Content=JsonContent.Create(new{id,enc=new{v=1,alg="AES-256-GCM",nonce,ct},supersedes=prev})};
            req.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
            await req.Content.LoadIntoBufferAsync();
            (await http.SendAsync(req)).EnsureSuccessStatusCode();
            prev=id;
        }
        async Task<string> Snapshot(){
            using var req=new HttpRequestMessage(HttpMethod.Get,root+"entries?history=1");
            req.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
            return await (await http.SendAsync(req)).Content.ReadAsStringAsync();
        }
        string before=await Snapshot();
        var m=await agent.Enroll(b,pw,"",false,token,Convert.ToBase64String(key),_=>{});
        if(before!=await Snapshot())throw new Exception("history changed");
        var history=await agent.Run(m,pw,"",new Operation("search",query:"old-data",history:true));
        if(!Enumerable.Range(0,3).All(i=>history.Contains("old-data"+i)))throw new Exception("history missing");
        Console.WriteLine("PASS historical records and corrections");
    }
}



