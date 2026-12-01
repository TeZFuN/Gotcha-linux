<div align="center">Gotcha LinuxНативный Linux-порт утилиты Gotcha для тестирования сетевой безопасности и стресс-тестирования сетевой инфраструктуры в контролируемой среде.Релизы · Оригинальный проект (Windows)</div>📌 О проектеGotcha Linux — порт проекта hedromanie/Gotcha под Linux. В актуальной ветке main проект переведён на стек C++ / CMake (Qt5) и Go с комплектом сетевых модулей и скриптами для быстрого запуска и сборки AppImage.Утилита рассчитана на работу в любых дистрибутивах Linux с поддержкой libpcap (Arch Linux, Manjaro, Debian, Ubuntu, Kali Linux, Fedora, RHEL, ALT Linux, Gentoo, Void Linux и др.).ПараметрЗначениеЯзыкиC++ (71.8%), Go (15.6%), Shell (12.2%), CMake (0.4%)Система сборкиCMake (CMakeLists.txt), Go modules (bin/go.mod)Формат поставкиИсходный код, скрипт запуска run.sh, сборка AppImage (build-appimage.sh)ПлатформаLinux (libpcap, сырые сокеты — требуются права root)⚡ Сетевые модули (bin/)В каталоге bin/ собраны модули на C++ и Go для различных сценариев тестирования сети.Модули на C++ФайлНазначениеARPspoof.cppТестирование ARP-спуфинга (ARP spoofing / MITM)DNSspoof.cppТестирование подмены DNS-ответов (DNS spoofing)DHCP.cppБазовая работа и тестирование протокола DHCPDHCPstarvation.cppТестирование исчерпания пула адресов (DHCP starvation)MACflood.cpp / mac_flood.cppПроверка устойчивости коммутаторов к переполнению таблицы MAC-адресов (MAC flooding)tcp_flood.cppНагрузочное тестирование TCP-трафиком (TCP flood)upddos.cppНагрузочное тестирование UDP-трафикомismp.cppМодуль работы с ICMP / сетевыми проверкамиМодули на GoФайлНазначениеmain.goТочка входа и маршрутизация Go-модулейARPspoof.goРеализация ARP-спуфинга на GoNParpT.goСетевой модуль ARP-тестированияNPicmpT.goСетевой модуль ICMP-тестированияNPtcpT.goСетевой модуль TCP-тестированияNPudpT.goСетевой модуль UDP-тестированияgo.mod / go.sumОписание зависимостей и контрольные суммы Go📦 Установка зависимостейДля сборки и работы проекта требуются компилятор C++, CMake, libpcap, Qt5 и Go (для модулей в bin/).<details open>
<summary><b>Arch Linux / Manjaro</b></summary>sudo pacman -S base-devel cmake git libpcap qt5-base go arp-scan
</details><details>
<summary><b>Debian / Ubuntu / Kali Linux</b></summary>sudo apt update
sudo apt install build-essential cmake git libpcap-dev qtbase5-dev golang arp-scan
</details><details>
<summary><b>Fedora / RHEL</b></summary>sudo dnf install gcc-c++ make cmake git libpcap-devel qt5-qtbase-devel golang arp-scan
</details><details>
<summary><b>Другие дистрибутивы (ALT Linux, Gentoo, Void Linux)</b></summary>Установите эквивалентные пакеты для вашей системы:Компилятор и сборка: gcc-c++ / clang, make, cmake, gitСетевые библиотеки: заголовочные файлы libpcap (libpcap-devel / libpcap-dev) и arp-scanGUI: базовые пакеты и dev-заголовки Qt5 (qt5-base / qtbase5-dev)Go: инструментарий go / golang</details>🚀 Сборка и запуск[!IMPORTANT]
Для работы с libpcap и сырыми сокетами приложению требуются права суперпользователя (root).1. Клонирование репозиторияgit clone https://github.com/TeZFuN/Gotcha-linux.git
cd Gotcha-linux
2. Быстрый запуск через run.shchmod +x run.sh
sudo ./run.sh
3. Ручная сборка через CMakemkdir -p build && cd build
cmake ..
cmake --build . -j$(nproc)
4. Сборка AppImageДля создания переносимого AppImage-пакета предусмотрен скрипт build-appimage.sh:chmod +x build-appimage.sh
./build-appimage.sh
[!TIP]
Для анализа и визуального контроля генерируемых пакетов во время тестирования удобно запускать Wireshark параллельно с утилитой.📂 Структура репозитория (main)Gotcha-linux/
├── bin/                    # Исходники сетевых модулей (C++ и Go)
│   ├── ARPspoof.cpp
│   ├── ARPspoof.go
│   ├── DHCP.cpp
│   ├── DHCPstarvation.cpp
│   ├── DNSspoof.cpp
│   ├── MACflood.cpp
│   ├── NParpT.go
│   ├── NPicmpT.go
│   ├── NPtcpT.go
│   ├── NPudpT.go
│   ├── go.mod
│   ├── go.sum
│   ├── ismp.cpp
│   ├── mac_flood.cpp
│   ├── main.go
│   ├── tcp_flood.cpp
│   └── upddos.cpp
├── CMakeLists.txt          # Конфигурация сборки CMake
├── main.cpp                # Основной исходный файл приложения (C++)
├── run.sh                  # Скрипт запуска
├── build-appimage.sh       # Скрипт сборки AppImage
└── README.md               # Документация проекта
🏷️ РелизыГотовые сборки и история версий (включая linux-v0.951 и Gotcha-linux_V0.99) доступны на странице Releases.⚠️ Дисклеймер[!CAUTION]
Этот инструмент предназначен исключительно для образовательных целей, исследований и авторизованного тестирования безопасности в изолированных или контролируемых сетях.Используйте Gotcha Linux только в собственных сетях или при наличии явного разрешения владельца инфраструктуры. Авторы проекта не несут ответственности за неправомерное использование утилиты или любой ущерб, вызванный её применением.🙏 Авторы и благодарностиhedromanie — автор оригинального проекта Gotcha для Windows.TeZFuN — автор и мейнтейнер Linux-порта Gotcha-linux.
