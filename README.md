# CamDesk 0.2.0 Preview

Предварительная версия интерфейса управления IP-камерами. Windows 10/11 x64, Microsoft Edge WebView2 Runtime и Windows PowerShell 5.1.

## Как запустить

Скачайте [CamDesk-Setup.exe](https://github.com/ekoshmuss/CamDesk/releases/latest/download/CamDesk-Setup.exe) из опубликованного релиза. Установщик копирует приложение в `%LOCALAPPDATA%\Programs\CamDesk Preview` для текущего пользователя. Отметьте нужные ярлыки и нажмите «Установить». Права администратора не нужны. EXE без цифровой подписи. Если WebView2 отсутствует, установите [официальную среду Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/).

В Preview работают установка, ярлыки, просмотр экранов, фильтры, переходы и проверка релизов. Поиск, устройства, авторизация, настройки камер, импорт и журнал демонстрационные. Не вводите реальные пароли. Данные макета сбрасываются при перезапуске. Проверка на физической Windows и камерах пока не проводилась.

Для удаления закройте программу и удалите папки `%LOCALAPPDATA%\Programs\CamDesk Preview`, `%LOCALAPPDATA%\CamDeskPreview` и ярлыки CamDesk Preview на рабочем столе, в меню «Пуск» и в папке автозагрузки (shell:startup), если они создавались.

## Обновление

Откройте «Настройки» → «Проверить обновления». Приложение запрашивает публичный GitHub Releases API только вручную. Вход не требуется. При наличии более новой стабильной версии нажмите «Скачать и установить». Приложение проверяет ID автора релиза ekoshmuss, адрес файла, размер и SHA-256 из GitHub API, затем открывает мастер и закрывается. Проверка контрольной суммы не заменяет подпись издателя. Пока нет публичного релиза, появится сообщение о недоступности.

## Состав

- desktop — Windows-приложение, установщик и тесты обновлений.
- design — исходный интерактивный макет, PDF и 22 PNG в архиве.
- prototype — отдельный ранний прототип ONVIF с локальным веб-интерфейсом. Он не подключён к Preview и может менять параметры реальных камер. См. README.txt в его папке.
- licenses — лицензии зависимостей.

## Сборка и публикация

Для сборки на Windows x64 нужны Go 1.24.5 или новее и доступ к зависимостям. Из корня запустите PowerShell.

```powershell
cd desktop
go test update.go update_test.go
go build -buildvcs=false -ldflags="-H windowsgui -s -w" -o ../CamDesk-Setup.exe .
cd ..
```

Для следующей версии измените version в desktop/update.go, пересоберите EXE, проверьте его, сохраните изменения в Git и отправьте в main. Под аккаунтом ekoshmuss опубликуйте стабильный релиз с соответствующим тегом вида v0.2.1 и одним установщиком CamDesk-Setup.exe. GitHub должен вернуть digest для вложения.

```powershell
gh release create v0.2.1 CamDesk-Setup.exe --repo ekoshmuss/CamDesk --target main --generate-notes
```
