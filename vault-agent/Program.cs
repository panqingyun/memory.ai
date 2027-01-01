using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Text.Json.Serialization;
using System.Text.Encodings.Web;
using System.Text.Unicode;

static partial class Program
{
    static readonly string DirectoryPath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"VaultAgent");
    static readonly string FilePath=Path.Combine(DirectoryPath,"binding.json");
    static readonly JsonSerializerOptions Display=new(){WriteIndented=true,Encoder=JavaScriptEncoder.Create(UnicodeRanges.BasicLatin,UnicodeRanges.CjkUnifiedIdeographs),DefaultIgnoreCondition=JsonIgnoreCondition.WhenWritingNull};
    [STAThread]
    static int Main(string[] args)
    {
        try {
            var op=args switch {
                [] or ["setup"] or ["verify"] => new Operation("verify"),
                ["request"] => JsonSerializer.Deserialize<Operation>(Console.OpenStandardInput(),new JsonSerializerOptions{UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow})!,
                _ => throw new Denied("无效操作。")
            };
            op.Validate();
            var binding=File.Exists(FilePath)?JsonSerializer.Deserialize<Binding>(File.ReadAllText(FilePath)):null;
            if(binding==null && op.action!="verify") return 3;
            using var gate=new Mutex(false,@"Global\VaultAgent.SinglePrompt.v1");
            try {if(!gate.WaitOne(0)) return 5;} catch(AbandonedMutexException) {}
            try {return binding==null && args is ([] or ["setup"]) ? Setup() : Show(op,binding);} finally {gate.ReleaseMutex();}
        } catch {return 2;}
    }
    static int Show(Operation op,Binding? saved)
    {
        bool verify=op.action=="verify";
        string title=op.action switch{"latest"=>"读取最近记忆","search"=>"搜索记忆","remember"=>"追加记忆",_=>"只读验证"};
        var panel=new StackPanel{Margin=new Thickness(28,20,28,22)};
        var w=new Window{Title="Vault Agent  ·  "+title,Width=510,SizeToContent=SizeToContent.Height,MaxHeight=SystemParameters.WorkArea.Height-30,
            WindowStartupLocation=WindowStartupLocation.CenterScreen,Background=Brushes.White,FontFamily=new FontFamily("Microsoft YaHei UI"),FontSize=14,
            Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto}};
        TextBlock Label(string text,double size=14){
            var b=new TextBlock{Text=text,FontSize=size,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,9,0,5),Foreground=Brushes.DarkSlateGray};
            panel.Children.Add(b);return b;
        }
        void Add(Control box){
            box.Padding=new Thickness(7,5,7,5);box.FontSize=15;box.HorizontalContentAlignment=HorizontalAlignment.Stretch; panel.Children.Add(box);
        }
        Label("VAULT AGENT     /     ai-memory",12).Foreground=Brushes.Teal;
        Label(title,23).FontWeight=FontWeights.SemiBold;
        Label("https://memory.net.ai/vault  →  /memory");
        if(verify) Label("仅尝试解密最新一条记忆，不展示正文。成功后只保存邮箱、条目 ID 和设备 ID。");
        else Add(new TextBox{Text=JsonSerializer.Serialize(op,Display),IsReadOnly=true,TextWrapping=TextWrapping.Wrap,MaxHeight=180,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
        Label("Vault 登录邮箱");
        var email=new TextBox{Text=saved?.Email??"",IsReadOnly=saved!=null,IsUndoEnabled=false};Add(email);
        Label("ai-memory 条目详情链接或 ID");
        var item=new TextBox{Text=saved?.Item.ToString()??"",IsReadOnly=saved!=null,IsUndoEnabled=false};Add(item);
        var hint=Label(saved==null?"在 Vault 网页点开条目，复制浏览器地址栏链接到上方。":"仅访问上面指定的条目。",13);
        item.TextChanged+=(_,_)=>{
            var matches=ItemLink.Parse(item.Text);
            hint.Foreground=matches.Length==1?Brushes.Teal:Brushes.Firebrick;
            hint.Text=matches.Length==1?"已提取 ID  "+matches[0].ToString():"请粘贴包含条目 ID 的详情网址，不能填条目名称。";
        };
        Label("Vault 主密码");
        var password=new PasswordBox();Add(password);
        var twoFactor=new CheckBox{Content="我的 Vault 已启用验证器（TOTP）",Margin=new Thickness(0,12,0,6)};panel.Children.Add(twoFactor);
        var otp=new PasswordBox{MaxLength=6,Visibility=Visibility.Collapsed};Add(otp);
        twoFactor.Checked+=(_,_)=>{otp.Visibility=Visibility.Visible;otp.Focus();};
        twoFactor.Unchecked+=(_,_)=>{otp.Clear();otp.Visibility=Visibility.Collapsed;};
        var status=Label("仅授权本次操作。关闭窗口即取消授权。",13);
        var actions=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right};
        panel.Children.Add(actions);
        var cancel=new Button{Content="取消",IsCancel=true,Width=84,Height=36};
        var approve=new Button{Content=verify?"验证并绑定":"授权一次",Margin=new Thickness(10,0,0,0),Width=130,Height=36,Background=Brushes.Teal,Foreground=Brushes.White};
        actions.Children.Add(cancel);actions.Children.Add(approve);
        int code=1;
        w.Loaded+=(_,_)=>{if(saved==null)email.Focus();else password.Focus();};
        approve.Click+=async (_,_)=>{
            void Invalid(Control field,string message){
                status.Text=message;status.Foreground=Brushes.Firebrick;
                field.BorderBrush=Brushes.Firebrick;field.Focus();
            }
            foreach(var f in new Control[]{email,item,password,otp}) f.ClearValue(Control.BorderBrushProperty);
            if(!System.Net.Mail.MailAddress.TryCreate(email.Text.Trim(),out var addr)){
                Invalid(email,"请输入登录 Vault 使用的完整邮箱地址。");return;
            }
            var ids=ItemLink.Parse(item.Text);
            if(ids.Length!=1){
                Invalid(item,ids.Length==0?"未找到条目 ID。请填 ai-memory 的 36 位 UUID，不能填名称、密钥或令牌。":"链接有多个 ID，请单独填目标条目的 UUID。");return;
            }
            if(password.SecurePassword.Length==0){Invalid(password,"请输入 Vault 主密码。");return;}
            if(twoFactor.IsChecked==true && otp.SecurePassword.Length!=6){Invalid(otp,"请输入 6 位验证码，未启用验证器请取消勾选。");return;}
            var binding=saved??new Binding(addr.Address,ids[0],Guid.NewGuid());
            var pw=password.Password;var totp=otp.Password;
            password.Clear();otp.Clear();panel.IsEnabled=false;
            status.Text="正在验证，操作开始后请等待结果…";status.Foreground=Brushes.Teal;
            var active=true;
            Agent? agent=null;
            string? localStage=null;
            w.Closing+=(_,e)=>e.Cancel=active;
            try {
                using var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false}){Timeout=TimeSpan.FromSeconds(25),MaxResponseContentBufferSize=16*1024*1024};
                agent=new Agent(http);
                var output=await Task.Run(()=>agent.Run(binding,pw,totp,op));
                if(verify && saved==null){
                    localStage="保存本机绑定";
                    Directory.CreateDirectory(DirectoryPath);
                    using var file=new FileStream(FilePath,FileMode.CreateNew,FileAccess.Write);
                    JsonSerializer.Serialize(file,binding with {Item=agent.VerifiedItem});
                }
                localStage="传回操作结果";
                if(Console.IsOutputRedirected) using(var stdout=Console.OpenStandardOutput()) stdout.Write(Encoding.UTF8.GetBytes(output+"\n"));
                code=0;
            } catch(Exception ex){
                var stage=localStage??agent?.Stage??"初始连接";
                status.Text=ex switch{
                    Denied err=>err.Message,
                    CryptographicException=>"解密失败。请检查记忆库密钥和 Vault 加密格式。",
                    HttpRequestException or TaskCanceledException=>"连接失败或超时，请检查网络。",
                    UnauthorizedAccessException=>$"{stage}失败，当前用户没有目录写入权限。",
                    JsonException=>$"{stage}失败，JSON 格式不兼容。",
                    FormatException=>$"{stage}失败，编码格式不匹配。",
                    _=>$"{stage}失败（{ex.GetType().Name}）。"
                };
                status.Foreground=Brushes.Firebrick;
                code=4;
            } finally {pw="";totp="";active=false;}
            if(code==0 && !verify){w.Close();return;}
            if(code==0) status.Text="验证成功，已解密一条记忆。未返回正文。";
            panel.IsEnabled=true;approve.Visibility=Visibility.Collapsed;cancel.Content="关闭";
            foreach(var control in new Control[]{email,item,password,otp,twoFactor})control.IsEnabled=false;
            cancel.Focus();
        };
        w.ShowDialog();
        return code;
    }
}

