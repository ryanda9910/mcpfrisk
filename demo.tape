# VHS tape — records the mcpfrisk demo to demo.gif. Run: bash make-demo.sh
Output demo.gif

Set Shell "bash"
Set FontSize 18
Set Width 1080
Set Height 720
Set Padding 24
Set Theme "Dracula"
Set TypingSpeed 32ms

Hide
Type "clear" Enter
Show

Type "mcpfrisk -- node test/fixtures/evil-server.js"
Sleep 500ms
Enter
Sleep 4s

Type "echo exit=$?"
Sleep 300ms
Enter
Sleep 2500ms
