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
├── vm-inventory.json
├── vm-connections.drawio
└── SITE/HOST/
    ├── metadata.json
    └── raw/
        ├── 01-command.txt
        └── NN-virtual-machines-details/
```

- `inventory.json` — нормализованная точка входа для построения схем;
- `vm-inventory.json` — нормализованный перечень ВМ, интерфейсов и общих виртуальных сегментов;
- `vm-connections.drawio` — многостраничная схема связей ВМ через виртуальные сети и наблюдаемый switching fabric;
- `summary.json` — состояние выполнения всех команд;
- `metadata.json` — контрольные суммы, коды возврата и ссылки на raw-файлы;
- `raw/` — исходные доказательства.

Каталоги создаются с правами `0700`, файлы — `0600`.
Процесс запускается с `umask 077`. Перед записью маскируются пароли, ключи,
токены, SNMP community и заголовки авторизации. После сбора каталог упаковывается
непосредственно в аутентифицированный зашифрованный архив
`openstack-collection-archives/RUN.tar.gz.age`; незашифрованный tar-файл не создаётся.
Исходный каталог удаляется только после успешной проверки архива. При ошибке
архивирования он остаётся с закрытыми правами, а коллектор возвращает код `5`.

Для работы шифрования требуется `age`:

```bash
brew install age
```

В локальном `config/security.json` задаются публичный `archive.recipient` и путь
`archive.identity_file` к закрытому ключу. Закрытый ключ должен находиться вне
репозитория, иметь права `0600` и не должен попадать в Git. Расшифровка:

```bash
age --decrypt --identity /secure/path/archive-age.key openstack-collection-archives/RUN.tar.gz.age | tar -xzf -
```

## Что собирается

Базовый Linux-профиль:

- hostname, ОС, ядро и время загрузки;
- CPU, память, диски;
- интерфейсы, адреса, маршруты и состояние сервисов.

Compute-профиль:

- все libvirt VM и их UUID;
- `dominfo`, XML-метаданные Nova, проект, пользователь, flavor и image каждой VM;
- интерфейсы, MAC, Neutron port UUID, адреса guest agent и диски каждой VM;
- сети libvirt;
- Linux bonding, OVS Interface/Port, bond и LACP;
- расширенная статистика VM на уровне `full`.

Control-профиль:

- все проекты и виртуальные машины через OpenStack API;
- подробная карточка, порты и тома каждой VM;
- hypervisor, compute service и service catalog;
- сети, подсети, Neutron ports, security groups и правила, маршрутизаторы, floating IP, volumes и images;
- server groups и flavors на уровне `full`.

Профиль `openstack_kolla_control` объединяет compute-сбор с read-only OpenStack API через стандартные Kolla-пути `/etc/kolla/admin-openrc.sh` и `/opt/kolla/bin/openstack`. Его следует назначать только одному доступному control-узлу каждого независимого OpenStack-кластера, чтобы не дублировать глобальный API-инвентарь. Профиль не выводит значения переменных авторизации и не сохраняет их в результатах.

## Интерпретация схемы ВМ

Связь ВМ с общей сетью отображается сплошной линией, когда сеть подтверждена данными Neutron с control-узла. Если доступен только compute-узел, пунктир показывает совпадение OVS local VLAN на одном гипервизоре либо наблюдаемое подключение к switching fabric. Local VLAN имеет локальную область значимости и не сопоставляется между гипервизорами без Neutron API. Такая линия не доказывает разрешённую L3/L4-связность: на неё могут влиять сегментация Neutron, security groups, маршрутизаторы и межсетевые экраны.

Схема и нормализованный VM-инвентарь содержат реальные сведения инфраструктуры, поэтому создаются только внутри защищённого результата сбора и никогда не включаются в Git.

Network-профиль:

- Linux bonding;
- топология, интерфейсы, bond и LACP Open vSwitch;
- network namespaces на уровне `full`.

Команды редактируются только в локальном `config/commands.json`. Коллектор отклоняет известные команды изменения состояния: перезагрузку, удаление, запуск/остановку VM, изменение systemd и OpenStack server actions.
