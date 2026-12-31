# ============================================================
# IR 应急取证采集 v5.4.0.5 - 图形化选择启动器
# 自动布局 + 高分屏适配 + 滚动内容区
# 单文件版使用编译时内嵌的采集器。
# ============================================================

param([switch]$CheckOnly,[int]$TestSelection=0)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop
[System.Windows.Forms.Application]::EnableVisualStyles()

$primary  = [System.Drawing.Color]::FromArgb(31, 78, 121)
$accent   = [System.Drawing.Color]::FromArgb(0, 120, 212)
$descGray = [System.Drawing.Color]::FromArgb(100, 100, 100)
$headerBg = [System.Drawing.Color]::FromArgb(238, 246, 252)
$bodyBg   = [System.Drawing.Color]::FromArgb(250, 251, 253)
$bottomBg = [System.Drawing.Color]::FromArgb(246, 247, 249)
$white    = [System.Drawing.Color]::White
$darkText = [System.Drawing.Color]::FromArgb(40, 40, 40)

function New-WrapLabel {
    param(
        [string]$Text,
        [System.Drawing.Color]$ForeColor = $descGray,
        [float]$FontSize = 9.5
    )
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $Text
    $lbl.AutoSize = $true
    $lbl.MaximumSize = New-Object System.Drawing.Size(760, 0)
    $lbl.Margin = New-Object System.Windows.Forms.Padding(4, 0, 4, 6)
    $lbl.ForeColor = $ForeColor
    $lbl.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", $FontSize)
    return $lbl
}

function New-ContentTable {
    $tlp = New-Object System.Windows.Forms.TableLayoutPanel
    $tlp.ColumnCount = 1
    $tlp.RowCount = 0
    $tlp.Dock = [System.Windows.Forms.DockStyle]::Fill
    $tlp.AutoSize = $true
    $tlp.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $tlp.Padding = New-Object System.Windows.Forms.Padding(16, 12, 16, 14)
    $tlp.Margin = New-Object System.Windows.Forms.Padding(0)
    $colStyle = New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)
    $tlp.ColumnStyles.Add($colStyle) | Out-Null
    return $tlp
}

function Add-AutoRow {
    param(
        [System.Windows.Forms.TableLayoutPanel]$Panel,
        [System.Windows.Forms.Control]$Control
    )
    $Panel.RowCount += 1
    $rowStyle = New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize)
    $Panel.RowStyles.Add($rowStyle) | Out-Null
    $Panel.Controls.Add($Control)
    $Panel.SetRow($Control, ($Panel.RowCount - 1))
    $Panel.SetColumn($Control, 0)
}

function New-SectionBox {
    param([string]$Title)
    $gb = New-Object System.Windows.Forms.GroupBox
    $gb.Text = $Title
    $gb.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 11, [System.Drawing.FontStyle]::Bold)
    $gb.ForeColor = $primary
    $gb.BackColor = $white
    $gb.Dock = [System.Windows.Forms.DockStyle]::Fill
    $gb.AutoSize = $true
    $gb.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $gb.Padding = New-Object System.Windows.Forms.Padding(14, 10, 14, 14)
    $gb.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 22)
    return $gb
}


function New-OptionCheckBox {
    param([string]$Text)
    $chk = New-Object System.Windows.Forms.CheckBox
    $chk.Text = $Text
    $chk.AutoSize = $true
    $chk.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10.5)
    $chk.ForeColor = $darkText
    $chk.Margin = New-Object System.Windows.Forms.Padding(4, 12, 4, 4)
    return $chk
}

function New-IRCollectForm {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "IR 应急取证采集 v5.4.0.5"
    $form.ClientSize = New-Object System.Drawing.Size(1000, 920)
    $form.MinimumSize = New-Object System.Drawing.Size(900, 820)
    $form.MaximumSize = New-Object System.Drawing.Size(1400, 1200)
    $form.StartPosition = "CenterScreen"
    $screen = [System.Windows.Forms.Screen]::FromPoint([System.Windows.Forms.Cursor]::Position).WorkingArea
    if ($form.Height -gt $screen.Height -or $form.Width -gt $screen.Width) {
        $form.MinimumSize = New-Object System.Drawing.Size([Math]::Min(900,$screen.Width),[Math]::Min(820,$screen.Height))
        $form.Size = New-Object System.Drawing.Size([Math]::Min($screen.Width,$form.Width),[Math]::Min($screen.Height,$form.Height))
    }
    $form.FormBorderStyle = "Sizable"
    $form.BackColor = $bodyBg
    $form.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9)
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font

    # ---------- Header ----------
    $header = New-Object System.Windows.Forms.TableLayoutPanel
    $header.Dock = [System.Windows.Forms.DockStyle]::Fill
    $header.ColumnCount = 1
    $header.RowCount = 2
    $header.AutoSize = $true
    $header.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $header.Padding = New-Object System.Windows.Forms.Padding(40, 22, 40, 16)
    $header.BackColor = $headerBg
    $header.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $header.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $header.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100))) | Out-Null

    $title = New-Object System.Windows.Forms.Label
    $title.Text = "IR 应急取证采集 v5.4.0.5"
    $title.AutoSize = $true
    $title.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 18, [System.Drawing.FontStyle]::Bold)
    $title.ForeColor = $primary
    $title.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 6)

    $subtitle = New-Object System.Windows.Forms.Label
     $subtitle.Text = "痕迹取证。默认检查临时目录和启动项，不遍历整盘、桌面、文档或下载目录。"
    $subtitle.AutoSize = $true
    $subtitle.MaximumSize = New-Object System.Drawing.Size(780, 0)
    $subtitle.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10)
    $subtitle.ForeColor = $descGray

    $header.Controls.Add($title)
    $header.SetRow($title, 0)
    $header.SetColumn($title, 0)
    $header.Controls.Add($subtitle)
    $header.SetRow($subtitle, 1)
    $header.SetColumn($subtitle, 0)

    # ---------- Scrollable content ----------
    $content = New-Object System.Windows.Forms.Panel
    $content.Dock = [System.Windows.Forms.DockStyle]::Fill
    $content.AutoScroll = $true
    $content.BackColor = $bodyBg

    $mainTlp = New-Object System.Windows.Forms.TableLayoutPanel
    $mainTlp.AutoSize = $true
    $mainTlp.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $mainTlp.Dock = [System.Windows.Forms.DockStyle]::Top
    $mainTlp.ColumnCount = 1
    $mainTlp.RowCount = 0
    $mainTlp.Padding = New-Object System.Windows.Forms.Padding(40, 20, 40, 28)
    $mainTlp.Margin = New-Object System.Windows.Forms.Padding(0)
    $mainCol = New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)
    $mainTlp.ColumnStyles.Add($mainCol) | Out-Null

     # ---------- 一、采集范围 ----------
     $modeBox = New-SectionBox -Title "一、采集范围"
     $modeTlp = New-ContentTable
 
     $lblDeep = New-WrapLabel -Text "每次都采集进程、网络、账号、持久化、事件日志，以及 Amcache、Shimcache、BAM、Prefetch、SRUM、跳转列表、扩展日志和浏览器深层记录。不再提供常规快照。"
     Add-AutoRow $modeTlp $lblDeep
 
     $modeBox.Controls.Add($modeTlp)
     Add-AutoRow $mainTlp $modeBox
 
    # ---------- 二、可选采集项 ----------
     $optBox = New-SectionBox -Title "一、可选采集项"
    $optTlp = New-ContentTable

    $chkSensitive = New-OptionCheckBox -Text "核验敏感文件元数据（-CheckFileMetadata）"
    $chkSensitive.Checked = $false
    Add-AutoRow $optTlp $chkSensitive

    $lblSensitive = New-WrapLabel -Text "对比系统配置文件在采集前后的大小、时间及属性。此项只检查元数据，不复制文件内容。"
    Add-AutoRow $optTlp $lblSensitive

    $chkSkip = New-OptionCheckBox -Text "跳过文件系统扫描（-SkipFileScan）"
    Add-AutoRow $optTlp $chkSkip

    $lblSkip = New-WrapLabel -Text "跳过文件特征与定向文件搜索。仍采集系统事件、浏览器历史和最近使用记录等痕迹。"
    Add-AutoRow $optTlp $lblSkip

    $chkSystem = New-OptionCheckBox -Text "扫描系统目录（-IncludeSystemDirs）"
    Add-AutoRow $optTlp $chkSystem

     $lblSystem = New-WrapLabel -Text "追加扫描 Windows\Temp、ProgramData、Program Files，排查系统级持久化与可疑载荷，耗时明显增加。"
     Add-AutoRow $optTlp $lblSystem
 
     $chkMemory = New-OptionCheckBox -Text "检测进程内存区域异常（-CheckMemoryRegions）"
     $chkMemory.Checked = $false
     Add-AutoRow $optTlp $chkMemory
 
     $lblMemory = New-WrapLabel -Text "检查同时可读、可写、可执行的内存区域（RWX），记录属性和检查覆盖情况，不读取内存内容。"
     Add-AutoRow $optTlp $lblMemory
 
     $chkRecover = New-OptionCheckBox -Text "尝试恢复已清空的事件日志（-RecoverClearedLogs）"
     Add-AutoRow $optTlp $chkRecover
 
     $lblRecover = New-WrapLabel -Text "默认关闭。只读取已有卷影副本中的事件日志，恢复结果取决于副本是否可用。"
     Add-AutoRow $optTlp $lblRecover

    $depthRow = New-Object System.Windows.Forms.TableLayoutPanel
    $depthRow.AutoSize = $true
    $depthRow.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $depthRow.ColumnCount = 3
    $depthRow.RowCount = 1
    $depthRow.Margin = New-Object System.Windows.Forms.Padding(4, 14, 4, 6)
    $depthRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $depthRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $depthRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100))) | Out-Null

    $lblDepth = New-Object System.Windows.Forms.Label
     $lblDepth.Text = "扫描子目录层数（-ScanDepth）："
    $lblDepth.AutoSize = $true
    $lblDepth.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10)
    $lblDepth.ForeColor = $darkText
    $lblDepth.Margin = New-Object System.Windows.Forms.Padding(4, 4, 8, 4)

    $numDepth = New-Object System.Windows.Forms.NumericUpDown
    $numDepth.Minimum = 1
    $numDepth.Maximum = 8
    $numDepth.Value = 5
    $numDepth.Width = 72
    $numDepth.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10)
    $numDepth.Margin = New-Object System.Windows.Forms.Padding(4, 4, 10, 4)

     $lblDepthDesc = New-WrapLabel -Text "默认 5 层。仅作用于选定的痕迹目录，层数越大越慢。"

    $depthRow.Controls.Add($lblDepth)
    $depthRow.SetRow($lblDepth, 0)
    $depthRow.SetColumn($lblDepth, 0)
    $depthRow.Controls.Add($numDepth)
    $depthRow.SetRow($numDepth, 0)
    $depthRow.SetColumn($numDepth, 1)
    $depthRow.Controls.Add($lblDepthDesc)
    $depthRow.SetRow($lblDepthDesc, 0)
    $depthRow.SetColumn($lblDepthDesc, 2)
    Add-AutoRow $optTlp $depthRow

    $optBox.Controls.Add($optTlp)
    Add-AutoRow $mainTlp $optBox

     # ---------- 二、定向采集 ----------
     $targetBox = New-SectionBox -Title "二、定向采集"
    $targetTlp = New-ContentTable

    $targetRow = New-Object System.Windows.Forms.TableLayoutPanel
    $targetRow.AutoSize = $true
    $targetRow.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $targetRow.ColumnCount = 2
    $targetRow.RowCount = 1
    $targetRow.Margin = New-Object System.Windows.Forms.Padding(4, 4, 4, 2)
    $targetRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $targetRow.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null

    $lblTarget = New-Object System.Windows.Forms.Label
    $lblTarget.Text = "定向目标（-Target）："
    $lblTarget.AutoSize = $true
    $lblTarget.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9.5)
    $lblTarget.ForeColor = $darkText
    $lblTarget.Margin = New-Object System.Windows.Forms.Padding(4, 5, 8, 4)

    $txtTarget = New-Object System.Windows.Forms.TextBox
    $txtTarget.Width = 360
    $txtTarget.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10)
    $txtTarget.Margin = New-Object System.Windows.Forms.Padding(4, 2, 4, 4)

    $targetRow.Controls.Add($lblTarget)
    $targetRow.SetRow($lblTarget, 0)
    $targetRow.SetColumn($lblTarget, 0)
    $targetRow.Controls.Add($txtTarget)
    $targetRow.SetRow($txtTarget, 0)
    $targetRow.SetColumn($txtTarget, 1)
    Add-AutoRow $targetTlp $targetRow

    $lblTargetDesc = New-WrapLabel -Text "可选。补充指定软件的进程、服务、注册表、计划任务与程序文件元数据；内置 tailscale，其他名称按关键词匹配。可留空跳过。"
    Add-AutoRow $targetTlp $lblTargetDesc

    $targetBox.Controls.Add($targetTlp)
    Add-AutoRow $mainTlp $targetBox

    $content.Controls.Add($mainTlp)

    # ---------- Bottom bar ----------
    $bottom = New-Object System.Windows.Forms.TableLayoutPanel
    $bottom.Dock = [System.Windows.Forms.DockStyle]::Fill
    $bottom.ColumnCount = 3
    $bottom.RowCount = 2
    $bottom.AutoSize = $true
    $bottom.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $bottom.Padding = New-Object System.Windows.Forms.Padding(40, 14, 40, 18)
    $bottom.BackColor = $bottomBg
    $bottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100))) | Out-Null
    $bottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $bottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $bottom.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $bottom.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null

    $lblInfo = New-WrapLabel -Text "点击[开始采集]后按需确认管理员权限。结果保存在 $env:SystemDrive\IR\IR_主机名_时间戳.zip。"
    $bottom.Controls.Add($lblInfo)
    $bottom.SetRow($lblInfo, 0)
    $bottom.SetColumn($lblInfo, 0)
    $bottom.SetColumnSpan($lblInfo, 3)

    $lblVer = New-Object System.Windows.Forms.Label
    $lblVer.Text = "版本 v5.4.0.5 · 本地测试 · 离线采集"
    $lblVer.AutoSize = $true
    $lblVer.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9.5)
    $lblVer.ForeColor = $descGray
    $lblVer.Margin = New-Object System.Windows.Forms.Padding(4, 10, 8, 0)
    $bottom.Controls.Add($lblVer)
    $bottom.SetRow($lblVer, 1)
    $bottom.SetColumn($lblVer, 0)

    $btnExit = New-Object System.Windows.Forms.Button
    $btnExit.Text = "退出"
    $btnExit.Width = 120
    $btnExit.Height = 48
    $btnExit.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 10.5)
    $btnExit.ForeColor = $darkText
    $btnExit.BackColor = $bottomBg
    $btnExit.FlatStyle = "Flat"
    $btnExit.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(200, 205, 212)
    $btnExit.Margin = New-Object System.Windows.Forms.Padding(8, 8, 8, 0)
    $btnExit.Dock = [System.Windows.Forms.DockStyle]::Fill

    $btnStart = New-Object System.Windows.Forms.Button
    $btnStart.Text = "开始采集"
    $btnStart.Width = 160
    $btnStart.Height = 48
    $btnStart.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 11, [System.Drawing.FontStyle]::Bold)
    $btnStart.ForeColor = $white
    $btnStart.BackColor = $accent
    $btnStart.FlatStyle = "Flat"
    $btnStart.FlatAppearance.BorderSize = 0
    $btnStart.Margin = New-Object System.Windows.Forms.Padding(8, 8, 0, 0)
    $btnStart.Dock = [System.Windows.Forms.DockStyle]::Fill

    $bottom.Controls.Add($btnExit)
    $bottom.SetRow($btnExit, 1)
    $bottom.SetColumn($btnExit, 1)
    $bottom.Controls.Add($btnStart)
    $bottom.SetRow($btnStart, 1)
    $bottom.SetColumn($btnStart, 2)

    # ---------- Root layout ----------
    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.Dock = [System.Windows.Forms.DockStyle]::Fill
    $root.ColumnCount = 1
    $root.RowCount = 3
    $root.Margin = New-Object System.Windows.Forms.Padding(0)
    $root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100))) | Out-Null
    $root.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $root.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100))) | Out-Null

    $root.Controls.Add($header)
    $root.SetRow($header, 0)
    $root.SetColumn($header, 0)
    $root.Controls.Add($content)
    $root.SetRow($content, 1)
    $root.SetColumn($content, 0)
    $root.Controls.Add($bottom)
    $root.SetRow($bottom, 2)
    $root.SetColumn($bottom, 0)

    $form.Controls.Add($root)

    # ---------- Events ----------
    $btnExit.Add_Click({
        $form.Close()
    })

    $saveOptions = {
        $name = ([string]$txtTarget.Text).Trim()
        if ($name -and $name -notmatch '^[\p{L}\p{N}_][\p{L}\p{N}_ .-]{0,63}$') {
            [void][System.Windows.Forms.MessageBox]::Show($form,"定向目标请填写软件名称，长度不超过 64 个字符。","检查名称")
            return
        }
        $form.Tag = @{Depth=[int]$numDepth.Value; Target=$name; Skip=[bool]$chkSkip.Checked;
                      SystemDirs=[bool]$chkSystem.Checked; Recover=[bool]$chkRecover.Checked;
                      Metadata=[bool]$chkSensitive.Checked; Regions=[bool]$chkMemory.Checked}
        $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
    }
    $btnStart.Add_Click($saveOptions)
    $form.AcceptButton = $btnStart
    $form.CancelButton = $btnExit
    try {
        if ($CheckOnly) {
            if (!$chkSensitive.Enabled -or !$chkMemory.Enabled -or $chkSensitive.Checked -or $chkMemory.Checked -or $numDepth.Value -ne 5) {throw '界面自检失败'}
            $chkSensitive.Checked = [bool]($TestSelection -band 8)
            $chkMemory.Checked = [bool]($TestSelection -band 16)
            & $saveOptions
        } else {
            [void]$form.ShowDialog()
        }
        if ($null -ne $form.Tag) {return $form.Tag}
    } finally { $form.Dispose() }
}
New-IRCollectForm
