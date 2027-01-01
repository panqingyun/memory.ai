using System.Net;
using System.Text.Json.Nodes;
using System.Web;
if(args is ["integration",var port]){await Integration.Run(port);return;}
var target=Guid.NewGuid();
if(ItemLink.Parse($"https://memory.net.ai/vault/#/vault?folderId={Guid.NewGuid()}&itemId={target}").Single()!=target || ItemLink.Parse("ai-memory").Length!=0) throw new Exception("link");
var fixture=JsonNode.Parse(Console.ReadLine()!)!;
var b=new Binding("agent@example.invalid",Guid.Parse(fixture["item"]!["id"]!.ToString()),Guid.NewGuid());
foreach(var mode in fixture["modern"]!=null?new[]{"verify","search","remember"}:new[]{"verify","latest","search","remember","wrong","mismatch","plain","leak","tamper","redirect","badop","empty","unbound"}){
    var mock=new Mock(fixture.DeepClone(),mode,b);
    using var http=new HttpClient(mock);
    var op=mode switch{
        "verify" or "empty"=>new Operation("verify"),
        "search"=>new Operation("search",query:"sample"),
        "remember"=>new Operation("remember",content:new Content("test","private-write","fact")),
        "badop"=>new Operation("dump"),
        _=>new Operation("latest")};
    string? result=null;
    var agent=new Agent(http);
    var binding=mode is "empty" or "unbound"?b with {Item=Guid.Empty}:b;
    try{result=await agent.Run(binding,mode=="wrong"?"bad-password":"fake-test-password","",op);}
    catch(Exception ex) when(ex is Denied or CryptographicException){}
    if((mode is "verify" or "latest" or "search" or "remember")!=(result!=null)) throw new Exception(mode);
    if(result!=null && (result.Contains("fake-") || result.Contains(fixture["token"]!.ToString()) ||
        result.Contains("sample")!=(mode is "latest" or "search"))) throw new Exception(mode);
    if(mock.ReadMemory!=(mode is "verify" or "latest" or "search" or "remember" or "tamper" or "leak"))throw new Exception(mode);
}
class Mock(JsonNode f,string mode,Binding b):HttpMessageHandler{
    public bool ReadMemory;
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req,CancellationToken ct){
        var url=req.RequestUri!;
        if(url.GetLeftPart(UriPartial.Authority)!="https://memory.net.ai")throw new Exception();
        HttpResponseMessage Ok(JsonNode data)=>new(HttpStatusCode.OK){Content=new StringContent(data.ToJsonString())};
        if(url.AbsolutePath.StartsWith("/vault/") && req.Headers.GetValues("Bitwarden-Client-Version").Single()!=typeof(Agent).Assembly.GetName().Version!.ToString(3))throw new Exception("missing client version");
        var bearer=req.Headers.Authorization?.Parameter;
        if(url.AbsolutePath=="/vault/identity/accounts/prelogin"){
            if(mode=="badop") throw new Exception();
            if(mode=="redirect") return new(HttpStatusCode.Redirect);
            return Ok(f["pre"]!);
        }
        if(url.AbsolutePath=="/vault/identity/connect/token"){
            var body=await req.Content!.ReadAsStringAsync(ct);
            if(body.Contains("fake-test-password")) throw new Exception();
            if(HttpUtility.ParseQueryString(body)["password"]!=f["auth"]!.ToString()) return new(HttpStatusCode.BadRequest);
            return Ok(f["login"]!);
        }
        if(url.AbsolutePath=="/vault/api/ciphers") throw new Exception("list forbidden");
        if(url.AbsolutePath=="/vault/api/ciphers/"+b.Item && bearer==f["login"]!["access_token"]!.ToString()){
            if(mode=="mismatch")f["item"]!["id"]=Guid.NewGuid().ToString();
            if(mode=="plain")f["item"]!["fields"]![0]!["type"]=0;
            return Ok(f["item"]!);
        }
        if(bearer!=f["token"]!.ToString())throw new Exception();
        ReadMemory=true;
        if(url.AbsolutePath=="/memory/api/remember" && mode=="remember"){
            var body=await req.Content!.ReadAsStringAsync(ct);
            if(body.Contains("private-write"))throw new Exception();
            Console.WriteLine(body);
            return Ok(JsonNode.Parse(body)!);
        }
        if(url.AbsolutePath!="/memory/api/"+(mode=="search"?"entries":"latest"))throw new Exception();
        if(mode=="tamper")f["row"]!["id"]=Guid.NewGuid().ToString();
        return Ok(new JsonObject{["total"]=1,["items"]=new JsonArray(f[mode=="leak"?"leak":"row"]!.DeepClone())});
    }
}
