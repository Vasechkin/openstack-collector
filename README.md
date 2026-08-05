# OpenStack Collector

Read-only коллектор собирает сведения о физических OpenStack-серверах, сетевых связях, bonding/LACP, Open vSwitch, libvirt и всех виртуальных машинах. Результат предназначен для последующей генерации схем и описания инфраструктуры.

В Python-коде нет адресов площадок, имён серверов, логинов или команд конкретной инфраструктуры. Всё поведение задаётся тремя локальными конфигурациями:

- `config/sites.csv` — транспорт, Teleport/SSH и логин;
- `config/hosts.csv` — серверы, роли и соответствие именам ресурсов Teleport;
- `config/commands.json` — только команды чтения, профили и правила раскрытия VM.

В поставку входят только обезличенные конфигурационные примеры с окончанием `.exampl`. Рабочие конфигурации и результаты сборов в неё не включаются.

## Требования

- Python 3.9 или новее;
- `tsh` для транспорта Teleport и/или системный `ssh`;
- действующая сессия Teleport;
- на серверах: стандартные Linux-утилиты и, в зависимости от роли, `openstack`, `virsh`, `ovs-vsctl`, `ovs-appctl`;
- права на `sudo -n` только для диагностических команд либо соответствующие команды следует пометить `optional` или убрать из локального профиля;
- OpenStack CLI на control-узле должен уже получать авторизацию из защищённого `clouds.yaml`, окружения сеанса или локального `command_prefix`. Секреты в конфигурацию проекта не записываются.

Зависимостей Python, кроме стандартной библиотеки, нет.

## Первоначальная настройка

```bash
cd /Users/podmarev/work/openstack-collector

cp config/sites.csv.exampl config/sites.csv
cp config/hosts.csv.exampl config/hosts.csv
cp config/commands.json.exampl config/commands.json
```

Заполните только файлы без суффикса `.exampl`. Они исключены из Git.

Рекомендуется хранить адреса и логины в переменных окружения:

```bash
export TELEPORT_PROXY_SITE_A='proxy.example.invalid'
export TELEPORT_USER='your-user'
export SERVER_LOGIN_SITE_A='server-login'
export SERVER_LOGIN_SITE_B='server-login'
```

Пароли, токены, OpenStack application credentials и приватные ключи в CSV/JSON не добавляются.

Если имя ресурса Teleport не совпадает с hostname, укажите его в столбце `resource`. Поле `command_prefix` в `sites.csv` позволяет добавить локально необходимую инициализацию командного окружения, но не должно содержать пароль или токен.

## Проверка и вход

```bash
python3 openstack_collector.py validate
python3 openstack_collector.py login
```

## Пробный запуск

Сначала проверьте один сервер:

```bash
python3 openstack_collector.py collect \
  --level core \
  --host control-01.example.invalid \
  --workers 1 \
  --command-timeout 120
```

Сбор по роли:

```bash
python3 openstack_collector.py collect --level core --role compute --workers 2
```

Полный сбор:

```bash
python3 openstack_collector.py collect --level full --workers 4 --command-timeout 180
```

## Результаты

Каждый запуск создаёт закрытый каталог:

```text
openstack-collection/YYYYMMDD-HHMMSS-microseconds/
├── run-config.json
├── summary.json
├── summary.csv
├── inventory.json
└── SITE/HOST/
    ├── metadata.json
    └── raw/
        ├── 01-command.txt
        └── NN-virtual-machines-details/
```

- `inventory.json` — нормализованная точка входа для построения схем;
- `summary.json` — состояние выполнения всех команд;
- `metadata.json` — контрольные суммы, коды возврата и ссылки на raw-файлы;
- `raw/` — исходные доказательства.

Каталоги создаются с правами `0700`, файлы — `0600`.

## Что собирается

Базовый Linux-профиль:

- hostname, ОС, ядро и время загрузки;
- CPU, память, диски;
- интерфейсы, адреса, маршруты и состояние сервисов.

Compute-профиль:

- все libvirt VM и их UUID;
- `dominfo`, интерфейсы и диски каждой VM;
- сети libvirt;
- Linux bonding, OVS bond и LACP;
- расширенная статистика VM на уровне `full`.

Control-профиль:

- все проекты и виртуальные машины через OpenStack API;
- подробная карточка, порты и тома каждой VM;
- hypervisor, compute service и service catalog;
- сети, подсети, маршрутизаторы, floating IP, volumes и images.

Network-профиль:

- Linux bonding;
- топология, интерфейсы, bond и LACP Open vSwitch;
- network namespaces на уровне `full`.

Команды редактируются только в локальном `config/commands.json`. Коллектор отклоняет известные команды изменения состояния: перезагрузку, удаление, запуск/остановку VM, изменение systemd и OpenStack server actions.
