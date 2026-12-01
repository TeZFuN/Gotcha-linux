<div align="center">

# 🛡️ Gotcha Linux

**Нативный Linux-порт утилиты [Gotcha](https://github.com/hedromanie/Gotcha) для тестирования сетевой безопасности и стресс-тестирования сетевой инфраструктуры в контролируемой среде.**

[![Platform](https://img.shields.io/badge/platform-Linux-informational?logo=linux&logoColor=white)](#)
[![C++](https://img.shields.io/badge/C%2B%2B-71.8%25-00599C?logo=cplusplus&logoColor=white)](#)
[![Go](https://img.shields.io/badge/Go-15.6%25-00ADD8?logo=go&logoColor=white)](#)
[![License](https://img.shields.io/badge/license-see%20repo-lightgrey)](#)

[Релизы](https://github.com/TeZFuN/Gotcha-linux/releases) · [Оригинальный проект (Windows)](https://github.com/hedromanie/Gotcha) · [Авторы](#-авторы-и-благодарности)

</div>

---

## 📑 Содержание

- [О проекте](#-о-проекте)
- [Сетевые модули](#-сетевые-модули-bin)
- [Установка зависимостей](#-установка-зависимостей)
- [Сборка и запуск](#-сборка-и-запуск)
- [Структура репозитория](#-структура-репозитория-main)
- [Релизы](#️-релизы)
- [Дисклеймер](#️-дисклеймер)
- [Авторы и благодарности](#-авторы-и-благодарности)

---

## 📌 О проекте

**Gotcha Linux** — порт проекта `hedromanie/Gotcha` под Linux. В актуальной ветке `main` проект переведён на стек **C++ / CMake (Qt5)** и **Go** с комплектом сетевых модулей и скриптами для быстрого запуска и сборки **AppImage**.

Утилита рассчитана на работу в любых дистрибутивах Linux с поддержкой `libpcap` (Arch Linux, Manjaro, Debian, Ubuntu, Kali Linux, Fedora, RHEL, ALT Linux, Gentoo, Void Linux и др.).

<div align="center">

| Параметр | Значение |
| :--- | :--- |
| **Языки** | C++ (71.8%), Go (15.6%), Shell (12.2%), CMake (0.4%) |
| **Система сборки** | CMake (`CMakeLists.txt`), Go modules (`bin/go.mod`) |
| **Формат поставки** | Исходный код, скрипт запуска `run.sh`, сборка AppImage (`build-appimage.sh`) |
| **Платформа** | Linux (`libpcap`, сырые сокеты — требуются права `root`) |

</div>

---

## ⚡ Сетевые модули (`bin/`)

В каталоге `bin/` собраны модули на **C++** и **Go** для различных сценариев тестирования сети.

### 🔹 Модули на C++

| Файл | Назначение |
| :--- | :--- |
| `ARPspoof.cpp` | Тестирование ARP-спуфинга (ARP spoofing / MITM) |
| `DNSspoof.cpp` | Тестирование подмены DNS-ответов (DNS spoofing) |
| `DHCP.cpp` | Базовая работа и тестирование протокола DHCP |
| `DHCPstarvation.cpp` | Тестирование исчерпания пула адресов (DHCP starvation) |
| `MACflood.cpp` / `mac_flood.cpp` | Проверка устойчивости коммутаторов к переполнению таблицы MAC-адресов (MAC flooding) |
| `tcp_flood.cpp` | Нагрузочное тестирование TCP-трафиком (TCP flood) |
| `upddos.cpp` | Нагрузочное тестирование UDP-трафиком |
| `ismp.cpp` | Модуль работы с ICMP / сетевыми проверками |

### 🔹 Модули на Go

| Файл | Назначение |
| :--- | :--- |
| `main.go` | Точка входа и маршрутизация Go-модулей |
| `ARPspoof.go` | Реализация ARP-спуфинга на Go |
| `NParpT.go` | Сетевой модуль ARP-тестирования |
| `NPicmpT.go` | Сетевой модуль ICMP-тестирования |
| `NPtcpT.go` | Сетевой модуль TCP-тестирования |
| `NPudpT.go` | Сетевой модуль UDP-тестирования |
| `go.mod` / `go.sum` | Описание зависимостей и контрольные суммы Go |

---

## 📦 Установка зависимостей

Для сборки и работы проекта требуются компилятор C++, CMake, `libpcap`, Qt5 и Go (для модулей в `bin/`).

<details open>
<summary><b>🟦 Arch Linux / Manjaro</b></summary>

```bash
sudo pacman -S base-devel cmake git libpcap qt5-base go arp-scan
```
</details>

<details>
<summary><b>🟥 Debian / Ubuntu / Kali Linux</b></summary>

```bash
sudo apt update
sudo apt install build-essential cmake git libpcap-dev qtbase5-dev golang arp-scan
```
</details>

<details>
<summary><b>🟦 Fedora / RHEL</b></summary>

```bash
sudo dnf install gcc-c++ make cmake git libpcap-devel qt5-qtbase-devel golang arp-scan
```
</details>

<details>
<summary><b>⬜ Другие дистрибутивы (ALT Linux, Gentoo, Void Linux)</b></summary>

Установите эквивалентные пакеты для вашей системы:

- **Компилятор и сборка:** `gcc-c++` / `clang`, `make`, `cmake`, `git`
- **Сетевые библиотеки:** заголовочные файлы `libpcap` (`libpcap-devel` / `libpcap-dev`) и `arp-scan`
- **GUI:** базовые пакеты и dev-заголовки **Qt5** (`qt5-base` / `qtbase5-dev`)
- **Go:** инструментарий `go` / `golang`

</details>

---

## 🚀 Сборка и запуск

> [!IMPORTANT]
> Для работы с `libpcap` и сырыми сокетами приложению требуются права суперпользователя (`root`).

### 1️⃣ Клонирование репозитория

```bash
git clone https://github.com/TeZFuN/Gotcha-linux.git
cd Gotcha-linux
```

### 2️⃣ Быстрый запуск через `run.sh`

```bash
chmod +x run.sh
sudo ./run.sh
```

### 3️⃣ Ручная сборка через CMake

```bash
mkdir -p build && cd build
cmake ..
cmake --build . -j$(nproc)
```

### 4️⃣ Сборка AppImage

Для создания переносимого AppImage-пакета предусмотрен скрипт `build-appimage.sh`:

```bash
chmod +x build-appimage.sh
./build-appimage.sh
```

> [!TIP]
> Для анализа и визуального контроля генерируемых пакетов во время тестирования удобно запускать **Wireshark** параллельно с утилитой.

---

## 📂 Структура репозитория (`main`)

```text
Gotcha-linux/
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
```

---

## 🏷️ Релизы

Готовые сборки и история версий (включая `linux-v0.951` и `Gotcha-linux_V0.99`) доступны на странице [**Releases**](https://github.com/TeZFuN/Gotcha-linux/releases).

---

## ⚠️ Дисклеймер

> [!CAUTION]
> Этот инструмент предназначен **исключительно для образовательных целей, исследований и авторизованного тестирования безопасности** в изолированных или контролируемых сетях.
>
> Используйте Gotcha Linux только в собственных сетях или при наличии явного разрешения владельца инфраструктуры. Авторы проекта не несут ответственности за неправомерное использование утилиты или любой ущерб, вызванный её применением.

---

## 🙏 Авторы и благодарности

| | |
| :--- | :--- |
| **[hedromanie](https://github.com/hedromanie)** | Автор оригинального проекта [Gotcha](https://github.com/hedromanie/Gotcha) для Windows |
| **[TeZFuN](https://github.com/TeZFuN)** | Автор и мейнтейнер Linux-порта [Gotcha-linux](https://github.com/TeZFuN/Gotcha-linux) |

<div align="center">

⭐ Если проект полезен — поставьте звезду на [GitHub](https://github.com/TeZFuN/Gotcha-linux)!

</div>
