# Native Windows masked input dialog for out-of-band 1Password secret entry.
# Reads a non-secret JSON spec from stdin and writes entered field values as JSON to stdout.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

$rawInput = [Console]::In.ReadToEnd()
if ([string]::IsNullOrWhiteSpace($rawInput)) {
    [Console]::Error.WriteLine('Dialog specification JSON is required on stdin.')
    exit 1
}

$spec = $rawInput | ConvertFrom-Json
$actionText = if ($spec.action) { [string]$spec.action } else { 'Save Secret to 1Password' }
$vaultText = if ($spec.vault) { [string]$spec.vault } else { '(unspecified)' }
$titleText = if ($spec.title) { [string]$spec.title } else { '(untitled)' }
$messageText = if ($spec.message) { [string]$spec.message } else { '' }
$fields = @($spec.fields)
if ($fields.Count -eq 0) {
    [Console]::Error.WriteLine('At least one field specification is required.')
    exit 1
}

$brushBg = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#181825')
$brushCard = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#24273A')
$brushInput = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#1E2030')
$brushBorder = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#494D64')
$brushText = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#CAD3F5')
$brushMuted = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#A5ADCB')
$brushAccent = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#8AADF4')
$brushAccentFg = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#181825')
$brushNoticeBg = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#1E2A38')
$brushNoticeFg = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#91D7E3')

$window = [System.Windows.Window]::new()
$window.Title = "1Password - $actionText"
$window.Width = 520
$window.SizeToContent = [System.Windows.SizeToContent]::Height
$window.MaxHeight = 680
$window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterScreen
$window.Topmost = $true
$window.Background = $brushBg
$window.Foreground = $brushText
$window.FontFamily = [System.Windows.Media.FontFamily]::new('Segoe UI')
$window.FontSize = 13
$window.ResizeMode = [System.Windows.ResizeMode]::CanResizeWithGrip

$root = [System.Windows.Controls.StackPanel]::new()
$root.Margin = [System.Windows.Thickness]::new(20)

$header = [System.Windows.Controls.TextBlock]::new()
$header.Text = $actionText
$header.FontSize = 18
$header.FontWeight = [System.Windows.FontWeights]::SemiBold
$header.Foreground = $brushText
$header.Margin = [System.Windows.Thickness]::new(0, 0, 0, 10)
[void]$root.Children.Add($header)

$metaBorder = [System.Windows.Controls.Border]::new()
$metaBorder.Background = $brushCard
$metaBorder.BorderBrush = $brushBorder
$metaBorder.BorderThickness = [System.Windows.Thickness]::new(1)
$metaBorder.CornerRadius = [System.Windows.CornerRadius]::new(6)
$metaBorder.Padding = [System.Windows.Thickness]::new(12, 10, 12, 10)
$metaBorder.Margin = [System.Windows.Thickness]::new(0, 0, 0, 12)

$metaStack = [System.Windows.Controls.StackPanel]::new()

$vaultLine = [System.Windows.Controls.TextBlock]::new()
$vaultLine.Text = "Vault: $vaultText"
$vaultLine.Foreground = $brushText
[void]$metaStack.Children.Add($vaultLine)

$titleLine = [System.Windows.Controls.TextBlock]::new()
$titleLine.Text = "Item:  $titleText"
$titleLine.Foreground = $brushText
$titleLine.Margin = [System.Windows.Thickness]::new(0, 2, 0, 0)
[void]$metaStack.Children.Add($titleLine)

if (-not [string]::IsNullOrWhiteSpace($messageText)) {
    $msgLine = [System.Windows.Controls.TextBlock]::new()
    $msgLine.Text = $messageText
    $msgLine.Foreground = $brushMuted
    $msgLine.TextWrapping = [System.Windows.TextWrapping]::Wrap
    $msgLine.Margin = [System.Windows.Thickness]::new(0, 6, 0, 0)
    [void]$metaStack.Children.Add($msgLine)
}

$metaBorder.Child = $metaStack
[void]$root.Children.Add($metaBorder)

$noticeBorder = [System.Windows.Controls.Border]::new()
$noticeBorder.Background = $brushNoticeBg
$noticeBorder.CornerRadius = [System.Windows.CornerRadius]::new(6)
$noticeBorder.Padding = [System.Windows.Thickness]::new(10, 8, 10, 8)
$noticeBorder.Margin = [System.Windows.Thickness]::new(0, 0, 0, 14)

$noticeText = [System.Windows.Controls.TextBlock]::new()
$noticeText.Text = 'Values go directly to 1Password CLI stdin and are never exposed to the AI agent or chat.'
$noticeText.Foreground = $brushNoticeFg
$noticeText.FontSize = 12
$noticeText.TextWrapping = [System.Windows.TextWrapping]::Wrap
$noticeBorder.Child = $noticeText
[void]$root.Children.Add($noticeBorder)

$controls = [System.Collections.Generic.List[object]]::new()
$firstFocus = $null

foreach ($field in $fields) {
    $fieldKey = [string]$field.key
    $fieldLabel = [string]$field.label
    $isMasked = if ($null -eq $field.masked) { $true } else { [bool]$field.masked }

    $labelRow = [System.Windows.Controls.DockPanel]::new()
    $labelRow.Margin = [System.Windows.Thickness]::new(0, 0, 0, 4)

    $lbl = [System.Windows.Controls.TextBlock]::new()
    $lbl.Text = $fieldLabel
    $lbl.Foreground = $brushText
    $lbl.FontWeight = [System.Windows.FontWeights]::Medium
    [System.Windows.Controls.DockPanel]::SetDock($lbl, [System.Windows.Controls.Dock]::Left)
    [void]$labelRow.Children.Add($lbl)

    if ($isMasked) {
        $pwBox = [System.Windows.Controls.PasswordBox]::new()
        $pwBox.Background = $brushInput
        $pwBox.Foreground = $brushText
        $pwBox.CaretBrush = $brushText
        $pwBox.BorderBrush = $brushBorder
        $pwBox.BorderThickness = [System.Windows.Thickness]::new(1)
        $pwBox.Padding = [System.Windows.Thickness]::new(8, 6, 8, 6)
        $pwBox.Margin = [System.Windows.Thickness]::new(0, 0, 0, 12)

        $plainBox = [System.Windows.Controls.TextBox]::new()
        $plainBox.Background = $brushInput
        $plainBox.Foreground = $brushText
        $plainBox.CaretBrush = $brushText
        $plainBox.BorderBrush = $brushBorder
        $plainBox.BorderThickness = [System.Windows.Thickness]::new(1)
        $plainBox.Padding = [System.Windows.Thickness]::new(8, 6, 8, 6)
        $plainBox.Margin = [System.Windows.Thickness]::new(0, 0, 0, 12)
        $plainBox.Visibility = [System.Windows.Visibility]::Collapsed

        $showCheck = [System.Windows.Controls.CheckBox]::new()
        $showCheck.Content = 'Show'
        $showCheck.Foreground = $brushMuted
        $showCheck.HorizontalAlignment = [System.Windows.HorizontalAlignment]::Right
        [System.Windows.Controls.DockPanel]::SetDock($showCheck, [System.Windows.Controls.Dock]::Right)

        $pair = [pscustomobject]@{
            Key      = $fieldKey
            Masked   = $true
            PwBox    = $pwBox
            PlainBox = $plainBox
            ShowBox  = $showCheck
        }

        $showCheck.Tag = $pair
        $showCheck.Add_Checked({
                param($sender, $e)
                $p = $sender.Tag
                $p.PlainBox.Text = $p.PwBox.Password
                $p.PwBox.Visibility = [System.Windows.Visibility]::Collapsed
                $p.PlainBox.Visibility = [System.Windows.Visibility]::Visible
                [void]$p.PlainBox.Focus()
            })
        $showCheck.Add_Unchecked({
                param($sender, $e)
                $p = $sender.Tag
                $p.PwBox.Password = $p.PlainBox.Text
                $p.PlainBox.Text = ''
                $p.PlainBox.Visibility = [System.Windows.Visibility]::Collapsed
                $p.PwBox.Visibility = [System.Windows.Visibility]::Visible
                [void]$p.PwBox.Focus()
            })

        [void]$labelRow.Children.Add($showCheck)
        [void]$root.Children.Add($labelRow)
        [void]$root.Children.Add($pwBox)
        [void]$root.Children.Add($plainBox)
        $controls.Add($pair)
        if ($null -eq $firstFocus) {
            $firstFocus = $pwBox
        }
    } else {
        $textBox = [System.Windows.Controls.TextBox]::new()
        $textBox.Background = $brushInput
        $textBox.Foreground = $brushText
        $textBox.CaretBrush = $brushText
        $textBox.BorderBrush = $brushBorder
        $textBox.BorderThickness = [System.Windows.Thickness]::new(1)
        $textBox.Padding = [System.Windows.Thickness]::new(8, 6, 8, 6)
        $textBox.Margin = [System.Windows.Thickness]::new(0, 0, 0, 12)

        [void]$root.Children.Add($labelRow)
        [void]$root.Children.Add($textBox)
        $controls.Add([pscustomobject]@{
                Key      = $fieldKey
                Masked   = $false
                PlainBox = $textBox
            })
        if ($null -eq $firstFocus) {
            $firstFocus = $textBox
        }
    }
}

$buttonRow = [System.Windows.Controls.StackPanel]::new()
$buttonRow.Orientation = [System.Windows.Controls.Orientation]::Horizontal
$buttonRow.HorizontalAlignment = [System.Windows.HorizontalAlignment]::Right
$buttonRow.Margin = [System.Windows.Thickness]::new(0, 6, 0, 0)

$cancelBtn = [System.Windows.Controls.Button]::new()
$cancelBtn.Content = 'Cancel'
$cancelBtn.Width = 96
$cancelBtn.Height = 32
$cancelBtn.IsCancel = $true
$cancelBtn.Background = $brushCard
$cancelBtn.Foreground = $brushText
$cancelBtn.BorderBrush = $brushBorder
$cancelBtn.Margin = [System.Windows.Thickness]::new(0, 0, 10, 0)

$saveBtn = [System.Windows.Controls.Button]::new()
$saveBtn.Content = 'Save to 1Password'
$saveBtn.Width = 148
$saveBtn.Height = 32
$saveBtn.IsDefault = $true
$saveBtn.Background = $brushAccent
$saveBtn.Foreground = $brushAccentFg
$saveBtn.BorderBrush = $brushAccent
$saveBtn.FontWeight = [System.Windows.FontWeights]::SemiBold
$saveBtn.Add_Click({
        $window.DialogResult = $true
        $window.Close()
    })

[void]$buttonRow.Children.Add($cancelBtn)
[void]$buttonRow.Children.Add($saveBtn)
[void]$root.Children.Add($buttonRow)

$scroll = [System.Windows.Controls.ScrollViewer]::new()
$scroll.VerticalScrollBarVisibility = [System.Windows.Controls.ScrollBarVisibility]::Auto
$scroll.Content = $root
$window.Content = $scroll

if ($null -ne $firstFocus) {
    $window.Add_ContentRendered({
            [void]$window.Activate()
            [void]$firstFocus.Focus()
        })
}

$accepted = $window.ShowDialog()

$output = @{}
foreach ($ctrl in $controls) {
    if ($ctrl.Masked) {
        if ($ctrl.ShowBox.IsChecked) {
            $output[$ctrl.Key] = [string]$ctrl.PlainBox.Text
        } else {
            $output[$ctrl.Key] = [string]$ctrl.PwBox.Password
        }
        $ctrl.PwBox.Clear()
        $ctrl.PlainBox.Text = ''
    } else {
        $output[$ctrl.Key] = [string]$ctrl.PlainBox.Text
        $ctrl.PlainBox.Text = ''
    }
}

if ($accepted -ne $true) {
    exit 2
}

$json = $output | ConvertTo-Json -Compress -Depth 3
[Console]::Out.Write($json)
exit 0
