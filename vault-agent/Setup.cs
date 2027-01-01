using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

static partial class Program
{
    record Pending(Binding Target,bool Activate);
    static readonly string PendingPath=Path.Combine(DirectoryPath,"pending.json");
    static void WriteNew<T>(string path,T value){
        var tmp=Path.Combine(DirectoryPath,Guid.NewGuid().ToString("N")+".tmp");
        try{
            using(var output=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write)){
                JsonSerializer.Serialize(output,value);
                output.Flush(true);
            }
            File.Move(tmp,path,false);
        }finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
    static int Setup(){
        var pending=File.Exists(PendingPath)? JsonSerializer.Deserialize<Pending>(File.ReadAllText(PendingPath)):null;
        var panel=new StackPanel{Margin=new Thickness(26,18,26,20)};
        var w=new Window{Title="AI Memory · 注册与迁移",Width=510,SizeToContent=SizeToContent.Height,MaxHeight=SystemParameters.WorkArea.Height-32,
            WindowStartupLocation=WindowStartupLocation.CenterScreen,Background=Brushes.White,FontFamily=new FontFamily("Microsoft YaHei UI"),FontSize=14,
            Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto}};
        TextBlock Note(string text,int size=14){
            var t=new TextBlock{Text=text,FontSize=size,Foreground=Brushes.DarkSlateGray,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,5)};
            panel.Children.Add(t);return t;
        }
        T Add<T>(T box) where T:Control{
            box.Padding=new Thickness(6);box.Margin=new Thickness(0,2,0,5);panel.Children.Add(box);return box;
        }
        Note("AI MEMORY    /    memory.net.ai",12).Foreground=Brushes.Teal;
        Note(pending!=null?"继续验证上次的绑定":"一个账号，连接个人记忆库",21).FontWeight=FontWeights.SemiBold;
        var mode=Add(new ComboBox{ItemsSource=new[]{"迁移已有记忆库 · 使用本机原凭据","迁移已有记忆库 · 输入原令牌和密钥","首次开通 · 创建空记忆库","绑定已有 ai-memory 条目"},SelectedIndex=File.Exists(Path.Combine(LegacyDir,"key.txt"))?0:2});
        var action=Note("",13);
        var register=Add(new CheckBox{Content="我已获管理员邀请，注册新的 Vault 账号"});
        Note("Vault 邮箱");
        var email=Add(new TextBox{Text=pending?.Target.Email??"",IsReadOnly=pending!=null,IsUndoEnabled=false});
        Note("Vault 主密码");
        var password=Add(new PasswordBox());
        var confirmLabel=Note("再次输入新主密码");
        var confirm=Add(new PasswordBox());
        var otpLabel=Note("动态验证码（未启用 TOTP 留空）");
        var otp=Add(new PasswordBox{MaxLength=6});
        var tokenLabel=Note("原记忆库访问令牌");
        var token=Add(new PasswordBox());
        var keyLabel=Note("原记忆库密钥（Base64）");
        var key=Add(new PasswordBox());
        var linkLabel=Note("已保存的 ai-memory 条目详情链接或 ID");
        var link=Add(new TextBox{IsUndoEnabled=false});
        var status=Note("主密码不会传给记忆库或 AI。完成后请另行妥善备份恢复信息。",13);
        var submit=Add(new Button{Content="继续",Height=42,Background=Brushes.Teal,Foreground=Brushes.White});
        var close=Add(new Button{Content="取消",IsCancel=true});
        int result=1;
        bool busy=false;
        w.Closing+=(_,e)=>e.Cancel=busy;
        void ShowIf(bool enabled,params UIElement[] controls){
            foreach(var ctrl in controls)ctrl.Visibility=enabled?Visibility.Visible:Visibility.Collapsed;
        }
        void Update(){
            int m=mode.SelectedIndex;
            if(m==3)register.IsChecked=false;
            bool create=register.IsChecked==true && pending==null;
            ShowIf(pending==null,mode);
            ShowIf(m!=3&&pending==null,register);
            ShowIf(create,confirmLabel,confirm);
            ShowIf(!create,otpLabel,otp);
            ShowIf(m==1&&pending==null,tokenLabel,token,keyLabel,key);
            ShowIf(m==3&&pending==null,linkLabel,link);
            action.Text=pending!=null?"已有待验证条目，只按 ID 回读，不重复创建。":m switch{
                0=>"读取本机 ai-memory 的 session.json 和 key.txt，核对所有历史记忆后新增一个加密登录条目。原文件和条目不变。",
                1=>"验证原令牌及全部历史密文，另签发令牌并将原密钥保存到新条目。原账号保持可用。",
                2=>"在 Vault 中创建 ai-memory 条目并自动绑定新库。已有记忆请选择迁移。",
                _=>"只读取指定条目，不会创建新条目。"};
            submit.Content=pending!=null?"继续验证":m==3?"只读验证并绑定":(create?"注册并":"")+(m==2?"开通记忆库":"迁移并绑定");
        }
        register.Checked+=(_,_)=>Update();register.Unchecked+=(_,_)=>Update();mode.SelectionChanged+=(_,_)=>Update();Update();
        submit.Click+=async(_,_)=>{
            var m=mode.SelectedIndex;
            var create=register.IsChecked==true;
            status.Foreground=Brushes.Firebrick;
            if(!System.Net.Mail.MailAddress.TryCreate(email.Text.Trim(),out var addr)||addr.Address!=email.Text.Trim()||password.SecurePassword.Length==0){status.Text="请填写邮箱和主密码。";return;}
            if(create&&(password.Password.Length<12||confirm.Password!=password.Password)){status.Text="两次主密码须相同，且至少 12 个字符。";return;}
            Guid item=Guid.Empty;
            if(pending==null&&m==3){
                var ids=ItemLink.Parse(link.Text);
                if(ids.Length!=1){status.Text="请提供单个条目 ID 或详情链接。";return;}
                item=ids[0];
            }
            var b=pending?.Target??new Binding(addr.Address,item,Guid.NewGuid());
            var pw=password.Password;var code=create?"":otp.Password;
            var oldToken=pending==null&&m==1?token.Password.Trim():null;
            var oldKey=pending==null&&m==1?key.Password.Trim():null;
            foreach(var box in new[]{password,confirm,otp,token,key})box.Clear();
            busy=true;panel.IsEnabled=false;status.Foreground=Brushes.Teal;status.Text="正在核对账号和加密数据，请等待结果…";
            using var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false}){Timeout=TimeSpan.FromSeconds(35),MaxResponseContentBufferSize=16*1024*1024};
            var agent=new Agent(http);
            try{
                Directory.CreateDirectory(DirectoryPath);
                if(File.Exists(FilePath))throw new Denied("已有绑定，不会覆盖。");
                if(pending==null&&m==0){
                    var session=JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(Path.Combine(LegacyDir,"session.json")));
                    oldToken=session.GetProperty("tokens").GetProperty("https://memory.net.ai/memory").GetString();
                    oldKey=File.ReadAllText(Path.Combine(LegacyDir,"key.txt")).Trim();
                }
                if(pending==null&&m<2&&(string.IsNullOrEmpty(oldKey)||string.IsNullOrEmpty(oldToken)))throw new Denied("需提供原令牌和密钥。");
                var bound=await Task.Run(()=>agent.Enroll(b,pw,code,create,oldToken,oldKey,
                    saved=>WriteNew(PendingPath,new Pending(saved,m==2)),pending?.Activate==true));
                WriteNew(FilePath,bound);
                if(File.Exists(PendingPath))File.Delete(PendingPath);
                result=0;status.Text="已绑定并完成记忆库校验。每次使用仍需授权。";
            }catch(Exception ex){
                status.Foreground=Brushes.Firebrick;
                status.Text=ex is Denied err?err.Message:ex is CryptographicException?"历史密文校验失败，原记录保持不变。":agent.Stage+"未完成（"+ex.GetType().Name+"）。";
                if(File.Exists(PendingPath))status.Text+=" 重新打开可继续验证。";
                else if(create)status.Text+=" 若 Vault 注册已完成，下次不要重复注册。";
            }finally{
                pw=code="";oldKey=oldToken=null;busy=false;
                foreach(UIElement control in panel.Children)control.IsEnabled=control==close||control==status;
                panel.IsEnabled=true;close.Content="关闭";close.Focus();
            }
        };
        w.ShowDialog();return result;
    }
    static readonly string LegacyDir=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),".config","ai-memory");
}
