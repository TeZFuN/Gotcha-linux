<div align="center">

# 🐧 Gotcha Linux

**Линукс-форк проекта [Gotcha](https://github.com/hedromanie/Gotcha) — инструмента для тестирования сетевой безопасности и стресс-тестирования, адаптированный под Linux.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux-informational)](#-установка)
[![Python](https://img.shields.io/badge/python-3-blue)](#-установка)
[![GUI](https://img.shields.io/badge/GUI-GTK3-orange)](#-возможности)

[Возможности](#-возможности) • [Установка](#-установка) • [Запуск](#-запуск) • [Дисклеймер](#-дисклеймер)

</div>

---

## 📖 О проекте

**Gotcha Linux** — официальный Linux-порт утилиты [hedromanie/Gotcha](https://github.com/hedromanie/Gotcha), изначально написанной под Windows. Форк адаптирует инструмент для работы на любом Linux-дистрибутиве, поддерживающем `libpcap`: Arch/Manjaro, Debian/Ubuntu/Kali, Fedora/RHEL, ALT Linux, Gentoo, Void Linux и др.

> Оригинальный проект (Windows): **[hedromanie/Gotcha](https://github.com/hedromanie/Gotcha)**
> Этот форк (Linux): **TeZFuN/Gotcha-linux**

## ✨ Возможности

- 🖥️ **Полнофункциональный GTK-интерфейс на Python** — замена оригинального Windows GUI.
- ⚡ **Нативные C++-бинарники** для сетевых модулей — используют `libpcap`, что обеспечивает максимальную производительность по сравнению с чисто Python-реализацией.
- 📦 **Портативность** — проект распространяется в виде архива с исходным кодом и разворачивается на любой Linux-системе без привязки к конкретному дистрибутиву.
- 🔧 Поддержка основных протокольных атак для контролируемого тестирования сетевой инфраструктуры (ARP, флуд-модули и т.д. — см. бинарники в `bin/`).

## 📦 Установка

### 1. Склонируйте репозиторий

```bash
git clone https://github.com/TeZFuN/Gotcha-linux.git
cd Gotcha-linux
```

### 2. Установите зависимости

<details>
<summary><b>Arch Linux / Manjaro</b></summary>

```bash
sudo pacman -S libpcap qt5-base base-devel python-gobject gtk3 arp-scan
pip3 install scapy netifaces
```
</details>

<details>
<summary><b>Debian / Ubuntu / Kali</b></summary>

```bash
sudo apt update
sudo apt install libpcap-dev qtbase5-dev build-essential python3-gi gir1.2-gtk-3.0 arp-scan
pip3 install scapy netifaces
```
</details>

<details>
<summary><b>Fedora / RHEL</b></summary>

```bash
sudo dnf install libpcap-devel qt5-qtbase-devel gcc-c++ make python3-gobject gtk3-devel arp-scan
pip3 install scapy netifaces
```
</details>

<details>
<summary><b>ALT Linux</b></summary>

```bash
sudo apt-get install libpcap-devel qt5-qtbase-devel gcc-c++ make python3-module-gi gtk+3.0 arp-scan
pip3 install scapy netifaces
```
</details>

<details>
<summary><b>Gentoo</b></summary>

```bash
sudo emerge net-libs/libpcap dev-qt/qtgui:5 sys-devel/gcc sys-devel/make dev-python/pygobject x11-libs/gtk+:3 net-analyzer/arp-scan
pip3 install scapy netifaces
```
</details>

<details>
<summary><b>Void Linux</b></summary>

```bash
sudo xbps-install -S libpcap-devel qt5-devel base-devel python3-PyGObject gtk+3-devel arp-scan
pip3 install scapy netifaces
```
</details>

## 🚀 Запуск

Программе требуются root-привилегии для работы с сырыми сокетами и `libpcap`:

```bash
sudo python3 newgui.py
```

> 💡 **Совет:** для мониторинга пакетов, генерируемых программой, рекомендуется параллельно запустить **[Wireshark](https://www.wireshark.org/)**.

## 📁 Структура репозитория

```
Gotcha-linux/
├── bin/          # нативные C++-бинарники сетевых модулей (libpcap)
├── newgui.py     # точка входа — GTK-интерфейс
└── README.md
```

## 🗒️ Релизы

Проект развивается через теги релизов (например, `linux-v0.951`, `Gotcha-linux_V0.99`) — актуальный список и changelog смотрите на странице **[Releases](https://github.com/TeZFuN/Gotcha-linux/releases)**.

## ⚠️ Дисклеймер

Gotcha Linux — инструмент для **тестирования сетевой безопасности в контролируемой среде** (собственная лаборатория, стенд, сеть, на использование которой у вас есть явное разрешение). Использование инструмента против чужой инфраструктуры без согласия владельца может быть незаконным. Автор и контрибьюторы не несут ответственности за неправомерное использование.

## 🤝 Благодарности

- **[hedromanie](https://github.com/hedromanie)** — автор оригинального проекта Gotcha (Windows)
- **[TeZFuN](https://github.com/TeZFuN)** — автор официального Linux-форка

## 📄 Лицензия

Проект распространяется под лицензией **MIT** — см. файл [LICENSE](LICENSE).
