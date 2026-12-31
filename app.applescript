-- The NOVA Watchman Mac app. When the schedule left a notice, it shows it, with a window that waits for an answer when a
-- sign-in looks strange. The window opens the incident report of the most serious one, or the log. Opened by hand, or by a
-- click on the notification, it looks again and opens the report.
on takeText(fileName)
	set filePath to quoted form of ((POSIX path of (path to home folder)) & "NOVA-watchman/" & fileName)
	try
		return do shell script "cat " & filePath & " && rm " & filePath
	on error
		return ""
	end try
end takeText

on watchman(command)
	do shell script "PATH=/usr/local/bin:/usr/bin:/bin /usr/local/bin/node " & quoted form of "@HERE@/watch.mjs" & " " & command
end watchman

on run
	set openedByHand to true
	repeat
		-- More can come in while a window waits for its answer.
		set noticeText to takeText("notice.txt")
		set popupText to takeText("popup.txt")
		if noticeText is "" and popupText is "" then exit repeat
		set openedByHand to false
		if noticeText is not "" then display notification noticeText with title "NOVA Watchman" sound name "Glass"
		if popupText is "" then
			delay 3
		else
			activate
			set answer to button returned of (display alert "Strange activity on NOVA" message popupText as critical buttons {"Later", "Show the log", "Open the report"} default button "Open the report")
			if answer is "Show the log" then watchman("show")
			if answer is "Open the report" then watchman("incident")
		end if
	end repeat
	if openedByHand then watchman("open")
end run

on reopen
	run
end reopen
