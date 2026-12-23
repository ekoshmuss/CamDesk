package main

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var createMutex = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateMutexW")
var user32 = windows.NewLazySystemDLL("user32.dll")

// Возвращает true, если копия единственная. Иначе показывает окно уже запущенной.
// Метка принадлежит процессу: Windows снимает её при закрытии или сбое программы.
func single(name, title string) bool {
	id, _ := windows.UTF16PtrFromString(`Local\CamDeskPreview.` + name)
	caption, _ := windows.UTF16PtrFromString(title)
	// Окна может не быть, если первая копия ещё открывается или уже закрывается
	// при обновлении, поэтому попытка повторяется.
	for until := time.Now().Add(6 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		// windows.CreateMutex из этой версии x/sys не сообщает, что метка уже есть.
		h, _, e := createMutex.Call(0, 0, uintptr(unsafe.Pointer(id)))
		if h != 0 && e != windows.ERROR_ALREADY_EXISTS {
			return true // дескриптор намеренно остаётся открытым до завершения процесса
		}
		if h != 0 {
			windows.CloseHandle(windows.Handle(h))
		}
		if w, _, _ := user32.NewProc("FindWindowW").Call(0, uintptr(unsafe.Pointer(caption))); w != 0 {
			if hidden, _, _ := user32.NewProc("IsIconic").Call(w); hidden != 0 {
				user32.NewProc("ShowWindow").Call(w, windows.SW_RESTORE)
			}
			user32.NewProc("SetForegroundWindow").Call(w)
			return false
		}
		if time.Now().After(until) {
			return false
		}
	}
}
