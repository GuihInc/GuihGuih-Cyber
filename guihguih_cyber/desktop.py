"""PySide6 desktop interface for the implemented local M1/M2 subset."""

import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from os import environ
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QObject, QSize, Qt, Signal
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .ai_setup import SAMPLE_KEY, install_sample, sample_dir
from .defender import Defender, DefenderError, merge_detections
from .engines import Engine, EngineError, build_engines
from .engines.ai import REQUIREMENTS as AI_REQUIREMENTS
from .engines.ai import LocalAiEngine, default_dirs, missing_packages
from .engines.clamav import ClamdEngine
from .engines.yara import DEFAULT_LICENSES, YaraEngine, parse_license_list
from .icons import make_icon
from .model_bundle import ModelError, key_fingerprint_of_file, trust_key
from .monitor import MODE_EVENTS, MODE_POLLING, FolderMonitor
from .native_protection import detect as detect_native_protection
from .overview_status import overview_status
from .quarantine import Quarantine
from .ransomware import ChangeBurstDetector
from .scanner import scan_path
from .storage import HistoryStore
from .sweep import SweepPlan, SweepTarget, plan_sweep, run_sweep
from .syscan import system_scan
from .ui_widgets import StatusRing, Tile
from .vault import ENCRYPTION_V1, KeyringProvider

LOGO_PATH = Path(__file__).with_name("assets") / "logo.png"


class Signals(QObject):
    completed = Signal(dict)
    monitor_event = Signal(str)
    ransomware_alert = Signal(dict)
    scan_progress = Signal(str)
    scan_failed = Signal(str)


class MainWindow(QMainWindow):
    def __init__(self, store=None, quarantine=None, engines: list[Engine] | None = None):
        super().__init__()
        self._engines_override = engines
        self.defender = Defender()
        self.last_report: dict | None = None
        self.setWindowTitle("GuihGuih Cyber")
        self.setWindowIcon(QIcon(str(LOGO_PATH)))
        self.resize(1120, 730)
        self.setMinimumSize(870, 625)
        self.store = store if store is not None else HistoryStore()
        self.quarantine = (
            quarantine if quarantine is not None else Quarantine(self.store, key_provider=KeyringProvider())
        )
        self.signals = Signals()
        self.signals.completed.connect(self.show_report)
        self.signals.scan_progress.connect(self._show_scan_progress)
        self.signals.scan_failed.connect(self._scan_failed)
        self._scanning = False
        self.signals.monitor_event.connect(self.monitor_event)
        self.signals.ransomware_alert.connect(self.show_ransomware_alert)
        self.cancel = threading.Event()
        self.ransomware_detector = ChangeBurstDetector(threshold=self._ransomware_threshold_preference())
        self.monitor = FolderMonitor(
            self._on_monitored_change,
            interval=self._monitor_interval_preference(),
        )
        self._build()
        self.store.apply_retention()
        self.refresh_history()
        self.refresh_quarantine()
        self.refresh_allowlist()

    def _build(self):
        central = QWidget()
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(218)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(14, 22, 14, 18)
        brand = QHBoxLayout()
        brand.setSpacing(8)
        brand.addWidget(self._logo(44))
        brand_text = QVBoxLayout()
        name = QLabel("GuihGuih")
        name.setObjectName("brand")
        edition = QLabel("C Y B E R")
        edition.setObjectName("accent")
        brand_text.addWidget(name)
        brand_text.addWidget(edition)
        brand.addLayout(brand_text, 1)
        sidebar_layout.addLayout(brand)
        sidebar_layout.addSpacing(22)
        nav = QListWidget()
        nav.setObjectName("navigation")
        nav.setIconSize(QSize(20, 20))
        for label, icon_name in (
            ("Visão geral", "home"),
            ("Verificação", "search"),
            ("Monitoramento", "eye"),
            ("Quarentena", "box"),
            ("Histórico", "clock"),
            ("GuihGuih AI", "chip"),
            ("Rede", "globe"),
            ("Ransomware", "lock"),
            ("Configurações", "gear"),
        ):
            nav.addItem(QListWidgetItem(make_icon(icon_name), label))
        self.nav = nav
        nav.setAccessibleName("Navegação principal")
        nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        sidebar_layout.addWidget(nav, 1)
        footer = QLabel("ANÁLISE LOCAL")
        footer.setObjectName("sidebarFooter")
        sidebar_layout.addWidget(footer)
        self.stack = QStackedWidget()
        nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        outer.addWidget(sidebar)
        outer.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        dashboard = QWidget()
        overview = QVBoxLayout(dashboard)
        overview.setContentsMargins(32, 26, 32, 24)
        overview.setSpacing(16)
        overview.addWidget(self._title("Visão geral", "Central de segurança local"))
        self.hero = QFrame()
        self.hero.setObjectName("hero")
        self.hero.setProperty("level", "none")
        hero_layout = QHBoxLayout(self.hero)
        hero_layout.setContentsMargins(28, 24, 28, 24)
        hero_layout.setSpacing(26)
        self.status_ring = StatusRing(150)
        hero_layout.addWidget(self.status_ring, 0, Qt.AlignmentFlag.AlignVCenter)
        hero_text = QVBoxLayout()
        hero_text.setSpacing(8)
        self.hero_title = QLabel("Nenhuma verificação ainda")
        self.hero_title.setObjectName("heroTitle")
        self.hero_title.setWordWrap(True)
        hero_text.addWidget(self.hero_title)
        self.hero_detail = QLabel("")
        self.hero_detail.setObjectName("muted")
        self.hero_detail.setWordWrap(True)
        hero_text.addWidget(self.hero_detail)
        hero_text.addSpacing(4)
        plan = system_scan(data_dir=self.store.path.parent)
        hero_buttons = QHBoxLayout()
        hero_buttons.setSpacing(10)
        self.system_scan_button = QPushButton(f"Varrer {plan.label}")
        self.system_scan_button.setObjectName("bigPrimary")
        self.system_scan_button.setAccessibleName(f"Varrer {plan.label}")
        self.system_scan_button.setToolTip(
            f"Lê todos os arquivos de {plan.root} com regras locais, SHA-256 e os motores que você ativou. Só leitura."
        )
        self.system_scan_button.clicked.connect(self.start_system_scan)
        hero_buttons.addWidget(self.system_scan_button)
        open_scan = QPushButton("Escolher pasta ou arquivo")
        open_scan.setObjectName("bigSecondary")
        open_scan.setAccessibleName("Abrir página de verificação")
        open_scan.clicked.connect(lambda: nav.setCurrentRow(1))
        hero_buttons.addWidget(open_scan)
        hero_buttons.addStretch()
        hero_text.addLayout(hero_buttons)
        footnote = QLabel(
            "Esta versão não faz proteção em tempo real: ela verifica quando você pede, só lê arquivos e nada é movido "
            "ou apagado sem a sua confirmação."
        )
        footnote.setObjectName("fine")
        footnote.setWordWrap(True)
        hero_text.addWidget(footnote)
        hero_layout.addLayout(hero_text, 1)
        overview.addWidget(self.hero)
        tools_title = QLabel("Módulos")
        tools_title.setObjectName("cardTitle")
        overview.addWidget(tools_title)
        grid = QGridLayout()
        grid.setSpacing(12)
        self.tiles = {}
        for position, (key, icon_name, title, row_index) in enumerate(
            (
                ("home", "folder", "Pasta pessoal", 1),
                ("monitor", "eye", "Monitoramento", 2),
                ("quarantine", "box", "Quarentena", 3),
                ("ai", "chip", "GuihGuih AI", 5),
                ("history", "clock", "Histórico", 4),
                ("system", "shield", "Antivírus do sistema", 8),
            )
        ):
            tile = Tile(icon_name, title)
            if key == "home":
                tile.clicked.connect(lambda: (nav.setCurrentRow(1), self.scan_home()))
            else:
                tile.clicked.connect(lambda checked=False, row_index=row_index: nav.setCurrentRow(row_index))
            grid.addWidget(tile, position // 3, position % 3)
            self.tiles[key] = tile
        for column in range(3):
            grid.setColumnStretch(column, 1)
        overview.addLayout(grid)
        overview.addStretch()
        self.stack.addWidget(dashboard)

        scan_page = QWidget()
        lay = QVBoxLayout(scan_page)
        lay.setContentsMargins(32, 26, 32, 24)
        lay.setSpacing(14)
        lay.addWidget(self._title("Verificação", "Selecione um arquivo ou uma pasta para analisar."))
        row = QHBoxLayout()
        self.quick_button = QPushButton("Selecionar pasta…")
        self.quick_button.clicked.connect(lambda: self.choose_scan(folder=True))
        row.addWidget(self.quick_button)
        self.quick_button.setObjectName("primary")
        full = QPushButton("Verificar pasta pessoal")
        full.clicked.connect(self.scan_home)
        row.addWidget(full)
        custom = QPushButton("Selecionar arquivo…")
        custom.clicked.connect(lambda: self.choose_scan(folder=False))
        row.addWidget(custom)
        cancel = QPushButton("Cancelar")
        cancel.clicked.connect(self.cancel.set)
        row.addWidget(cancel)
        lay.addLayout(row)
        sweep_row = QHBoxLayout()
        self.sweep_button = QPushButton("Vassoura: mover achados para a quarentena…")
        self.sweep_button.clicked.connect(self.start_sweep)
        sweep_row.addWidget(self.sweep_button)
        allow = QPushButton("Confiar no arquivo selecionado…")
        allow.clicked.connect(self.allow_selected_result)
        sweep_row.addWidget(allow)
        sweep_row.addStretch()
        lay.addLayout(sweep_row)
        self.summary = QLabel("Nenhuma verificação nesta sessão")
        self.summary.setObjectName("muted")
        lay.addWidget(self.summary)
        self.results = QTableWidget(0, 4)
        self.results.setHorizontalHeaderLabels(["Estado", "Arquivo", "SHA-256", "Detecção / motivo"])
        self.results.horizontalHeader().setStretchLastSection(True)
        self.results.horizontalHeader().setSectionResizeMode(1, self.results.horizontalHeader().ResizeMode.Stretch)
        lay.addWidget(self.results, 1)
        note = QLabel("Sem achados: nenhuma regra local correspondeu aos arquivos analisados.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        lay.addWidget(note)
        self.stack.addWidget(scan_page)

        self.monitor_page = QWidget()
        ml = QVBoxLayout(self.monitor_page)
        ml.setContentsMargins(32, 28, 32, 24)
        ml.addWidget(self._title("Monitoramento de pastas", "Somente caminhos adicionados explicitamente"))
        controls = QHBoxLayout()
        add = QPushButton("Adicionar pasta")
        add.clicked.connect(self.add_monitor_folder)
        controls.addWidget(add)
        start = QPushButton("Iniciar")
        start.clicked.connect(self.start_monitor)
        controls.addWidget(start)
        stop = QPushButton("Parar")
        stop.clicked.connect(self.stop_monitor)
        controls.addWidget(stop)
        ml.addLayout(controls)
        self.mon_status = QLabel("Desligado")
        ml.addWidget(self.mon_status)
        self.mon_events = QListWidget()
        ml.addWidget(self.mon_events, 1)
        self.stack.addWidget(self.monitor_page)

        self.quarantine_page = QWidget()
        ql = QVBoxLayout(self.quarantine_page)
        ql.setContentsMargins(32, 28, 32, 24)
        ql.addWidget(
            self._title(
                "Quarentena reversível",
                "Cópia criptografada no disco, com a chave no cofre do sistema; não apaga a origem",
            )
        )
        quarantine_controls = QHBoxLayout()
        qadd = QPushButton("Adicionar cópia à quarentena…")
        qadd.clicked.connect(self.quarantine_file)
        quarantine_controls.addWidget(qadd)
        restore = QPushButton("Restaurar selecionado…")
        restore.clicked.connect(self.restore_selected)
        quarantine_controls.addWidget(restore)
        purge = QPushButton("Excluir cópia selecionada…")
        purge.clicked.connect(self.purge_selected)
        quarantine_controls.addWidget(purge)
        ql.addLayout(quarantine_controls)
        self.qtable = QTableWidget(0, 4)
        self.qtable.setHorizontalHeaderLabels(["ID", "Origem", "SHA-256", "Proteção"])
        self.qtable.horizontalHeader().setStretchLastSection(True)
        self.qtable.horizontalHeader().setSectionResizeMode(1, self.qtable.horizontalHeader().ResizeMode.Stretch)
        ql.addWidget(self.qtable, 1)
        allow_title = QLabel("Lista de confiança (a vassoura ignora estes SHA-256)")
        allow_title.setObjectName("cardTitle")
        ql.addWidget(allow_title)
        self.allow_table = QTableWidget(0, 3)
        self.allow_table.setHorizontalHeaderLabels(["SHA-256", "Caminho quando adicionado", "Desde"])
        self.allow_table.horizontalHeader().setStretchLastSection(True)
        self.allow_table.setMaximumHeight(140)
        ql.addWidget(self.allow_table)
        remove_allowed = QPushButton("Remover da lista de confiança")
        remove_allowed.clicked.connect(self.remove_allowed_selected)
        ql.addWidget(remove_allowed)
        self.stack.addWidget(self.quarantine_page)

        for title, detail in [
            ("Histórico", "Sessões SQLite locais"),
            ("GuihGuih AI", "Experimental · modelo de amostra, não validado"),
            ("Rede", "Não implementado"),
        ]:
            page = QWidget()
            pl = QVBoxLayout(page)
            pl.setContentsMargins(32, 28, 32, 24)
            pl.addWidget(self._title(title, detail))
            if title == "Histórico":
                self.history = QTableWidget(0, 5)
                self.history.setHorizontalHeaderLabels(["Sessão", "Data UTC", "Caminho", "Arquivos", "Achados"])
                self.history.horizontalHeader().setStretchLastSection(True)
                self.history.horizontalHeader().setSectionResizeMode(
                    2, self.history.horizontalHeader().ResizeMode.Stretch
                )
                pl.addWidget(self.history, 1)
            elif title == "GuihGuih AI":
                self._build_ai_page(pl)
            else:
                note = QLabel(self._feature_note(title))
                note.setWordWrap(True)
                note.setObjectName("muted")
                note.setProperty("class", "featureNote")
                pl.addWidget(note)
            pl.addStretch()
            self.stack.addWidget(page)
        self._build_ransomware_page()
        self._build_settings_page()
        nav.currentRowChanged.connect(lambda row: self.refresh_ai_page() if row == 5 else None)
        nav.setCurrentRow(0)
        self.setStyleSheet(STYLE)

    def _monitor_interval_preference(self):
        raw = self.store.get_preference("monitor_poll_interval", "2.0")
        try:
            interval = float(raw)
        except (TypeError, ValueError):
            return 2.0
        return interval if interval in (1.0, 2.0, 5.0) else 2.0

    def _ransomware_threshold_preference(self):
        raw = self.store.get_preference("ransomware_change_threshold", "20")
        try:
            threshold = int(raw)
        except (TypeError, ValueError):
            return 20
        return threshold if threshold in (10, 20, 50) else 20

    def _build_ransomware_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 28, 32, 24)
        layout.setSpacing(16)
        layout.addWidget(
            self._title(
                "Monitor de alterações rápidas",
                "Heurística local experimental para pastas que você adicionou ao Monitoramento",
            )
        )
        status = self._card(
            "ALERTA LOCAL · SEM BLOQUEIO",
            "Detecção de rajadas de alterações",
            "Avisa quando muitos arquivos são criados ou alterados rapidamente. O monitor usa eventos do sistema quando disponíveis (ou polling) e pode não observar todas as operações.",
        )
        layout.addWidget(status)
        self.ransomware_status = QLabel("Aguardando alterações nas pastas monitoradas.")
        self.ransomware_status.setObjectName("muted")
        self.ransomware_status.setWordWrap(True)
        layout.addWidget(self.ransomware_status)
        self.ransomware_alerts = QListWidget()
        self.ransomware_alerts.setAccessibleName("Alertas locais de alterações rápidas")
        layout.addWidget(self.ransomware_alerts, 1)
        note = QLabel(
            "Para usar: adicione uma pasta e inicie o monitoramento na página Monitoramento. "
            "Este recurso não bloqueia processos, não restaura arquivos e não detecta todos os ataques. "
            "Use o antivírus nativo do sistema em conjunto. Alertas são salvos localmente."
        )
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.stack.addWidget(page)
        self.refresh_ransomware_alerts()

    def refresh_ransomware_alerts(self):
        if not hasattr(self, "ransomware_alerts"):
            return
        self.ransomware_alerts.clear()
        for alert in self.store.recent_security_alerts(50):
            self.ransomware_alerts.addItem(self._format_ransomware_alert(alert))

    @staticmethod
    def _format_ransomware_alert(alert):
        timestamp = alert["created_at"].replace("T", " ").split(".")[0]
        return (
            f"{timestamp} UTC · {alert['event_count']} arquivos diferentes em "
            f"{alert['window_seconds']:g} s · {alert['rule_id']}"
        )

    def _on_monitored_change(self, path):
        self.signals.monitor_event.emit(str(path))
        alert = self.ransomware_detector.record_change(str(path))
        if alert:
            alert["rule_id"] = "LOCAL-CHANGE-BURST"
            alert["id"] = self.store.save_security_alert(alert)
            self.signals.ransomware_alert.emit(alert)

    def show_ransomware_alert(self, alert):
        self.ransomware_status.setText(
            f"Alerta: {alert['event_count']} arquivos diferentes alterados em "
            f"{alert['window_seconds']:g} segundos. Revise a atividade."
        )
        self.ransomware_alerts.insertItem(0, self._format_ransomware_alert(alert))

    def _build_settings_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 28, 32, 24)
        layout.setSpacing(16)
        layout.addWidget(self._title("Configurações", "Preferências locais do GuihGuih Cyber"))

        privacy = self._card(
            "PRIVACIDADE",
            "Seus dados ficam neste dispositivo",
            "Histórico e preferências são salvos localmente em SQLite. O app não envia arquivos ou hashes para serviços externos.",
        )
        privacy.setProperty("class", "settingsCard")
        layout.addWidget(privacy)

        monitor_card = QFrame()
        monitor_card.setObjectName("card")
        form = QFormLayout(monitor_card)
        form.setContentsMargins(18, 16, 18, 16)
        form.setHorizontalSpacing(24)
        form.setVerticalSpacing(12)
        heading = QLabel("Monitoramento")
        heading.setObjectName("cardTitle")
        form.addRow(heading)
        self.monitor_interval = QComboBox()
        self.monitor_interval.addItem("1 segundo · mais frequente", 1.0)
        self.monitor_interval.addItem("2 segundos · equilibrado", 2.0)
        self.monitor_interval.addItem("5 segundos · menor uso de recursos", 5.0)
        active_interval = self._monitor_interval_preference()
        self.monitor_interval.setCurrentIndex(
            next(
                i for i in range(self.monitor_interval.count()) if self.monitor_interval.itemData(i) == active_interval
            )
        )
        form.addRow(
            "Frequência do polling (só quando os eventos do sistema não estiverem disponíveis)", self.monitor_interval
        )
        self.ransomware_threshold = QComboBox()
        self.ransomware_threshold.addItem("10 arquivos diferentes em 10 s · sensível", 10)
        self.ransomware_threshold.addItem("20 arquivos diferentes em 10 s · equilibrado", 20)
        self.ransomware_threshold.addItem("50 arquivos diferentes em 10 s · menos alertas", 50)
        active_threshold = self._ransomware_threshold_preference()
        self.ransomware_threshold.setCurrentIndex(
            next(
                i
                for i in range(self.ransomware_threshold.count())
                if self.ransomware_threshold.itemData(i) == active_threshold
            )
        )
        form.addRow("Alertar a partir de", self.ransomware_threshold)
        self.history_retention = QComboBox()
        for days, label in (
            (30, "30 dias"),
            (90, "90 dias"),
            (180, "180 dias · padrão"),
            (365, "1 ano"),
            (0, "Sem limite"),
        ):
            self.history_retention.addItem(label, days)
        self.history_retention.setCurrentIndex(self.history_retention.findData(self.store.retention_days()))
        form.addRow("Manter histórico de verificações e alertas por", self.history_retention)
        self.settings_feedback = QLabel(
            "A preferência é salva neste dispositivo e vale para o monitoramento configurado."
        )
        self.settings_feedback.setObjectName("muted")
        self.settings_feedback.setWordWrap(True)
        form.addRow(self.settings_feedback)
        save = QPushButton("Salvar preferência")
        save.setObjectName("primary")
        save.clicked.connect(self.save_settings)
        form.addRow(save)
        layout.addWidget(monitor_card)

        engine_card = QFrame()
        engine_card.setObjectName("card")
        engine_form = QFormLayout(engine_card)
        engine_form.setContentsMargins(18, 16, 18, 16)
        engine_form.setHorizontalSpacing(24)
        engine_form.setVerticalSpacing(12)
        engine_heading = QLabel("Motores de assinatura (opcionais)")
        engine_heading.setObjectName("cardTitle")
        engine_form.addRow(engine_heading)
        engine_note = QLabel(
            "O ClamAV é um programa separado, instalado por você (licença GPL-2.0; não é incluído no GuihGuih Cyber). "
            "O arquivo é enviado apenas ao serviço clamd local por soquete Unix ou 127.0.0.1; nada sai desta máquina "
            "e as assinaturas são atualizadas pelo seu freshclam, não por este aplicativo. A verificação é sob demanda: "
            "não bloqueia a execução de programas e não substitui o Microsoft Defender."
        )
        engine_note.setObjectName("muted")
        engine_note.setWordWrap(True)
        engine_form.addRow(engine_note)
        self.clamav_enabled = QCheckBox("Usar ClamAV (clamd local) nas verificações")
        self.clamav_enabled.setChecked(self.store.get_preference("clamav_enabled", "0") == "1")
        engine_form.addRow(self.clamav_enabled)
        self.clamd_address = QLineEdit(self.store.get_preference("clamd_address", "") or "")
        self.clamd_address.setPlaceholderText("automático · ou /caminho/clamd.ctl · ou 127.0.0.1:3310")
        engine_form.addRow("Endereço do clamd", self.clamd_address)
        self.engine_status = QLabel("ClamAV desativado.")
        self.engine_status.setObjectName("muted")
        self.engine_status.setWordWrap(True)
        engine_form.addRow(self.engine_status)
        test_engine = QPushButton("Testar conexão e salvar")
        test_engine.clicked.connect(self.save_engine_settings)
        engine_form.addRow(test_engine)

        yara_heading = QLabel("YARA-X: suas próprias regras (opcional)")
        yara_heading.setObjectName("cardTitle")
        engine_form.addRow(yara_heading)
        yara_note = QLabel(
            "As regras não vêm com o aplicativo: você escolhe uma pasta com um pacote por subpasta, cada um com pack.json "
            "(name, version, license SPDX) e arquivos .yar/.yara. Pacotes sem manifesto ou com licença fora da lista "
            "abaixo são recusados; a licença é a que o autor do pacote declara, o app não consegue prová-la. "
            "Tudo roda offline, com limite de tamanho e tempo por arquivo. Regras de terceiros geram falsos positivos."
        )
        yara_note.setObjectName("muted")
        yara_note.setWordWrap(True)
        engine_form.addRow(yara_note)
        self.yara_enabled = QCheckBox("Usar regras YARA-X nas verificações")
        self.yara_enabled.setChecked(self.store.get_preference("yara_enabled", "0") == "1")
        engine_form.addRow(self.yara_enabled)
        self.yara_dir = QLineEdit(self.store.get_preference("yara_rules_dir", "") or "")
        self.yara_dir.setPlaceholderText("pasta com os pacotes de regras")
        browse_yara = QPushButton("Escolher pasta…")
        browse_yara.clicked.connect(self.choose_yara_dir)
        folder_row = QHBoxLayout()
        folder_row.addWidget(self.yara_dir, 1)
        folder_row.addWidget(browse_yara)
        engine_form.addRow("Pasta de regras", folder_row)
        self.yara_licenses = QLineEdit(self.store.get_preference("yara_allowed_licenses", "") or "")
        self.yara_licenses.setPlaceholderText("padrão: " + ", ".join(sorted(DEFAULT_LICENSES)))
        engine_form.addRow("Licenças aceitas (SPDX, separadas por vírgula)", self.yara_licenses)
        self.yara_status = QLabel("YARA-X desativado.")
        self.yara_status.setObjectName("muted")
        self.yara_status.setWordWrap(True)
        engine_form.addRow(self.yara_status)
        test_yara = QPushButton("Testar regras e salvar")
        test_yara.clicked.connect(self.save_yara_settings)
        engine_form.addRow(test_yara)

        ai_heading = QLabel("IA local (experimental)")
        ai_heading.setObjectName("cardTitle")
        engine_form.addRow(ai_heading)
        ai_note = QLabel(
            "Um modelo de aprendizado de máquina que roda neste computador (ONNX), treinado offline com o conjunto público "
            "EMBER2024 (Apache-2.0). Avalia só executáveis Windows (PE) e devolve uma estimativa de risco, não um veredito: "
            "achados da IA nunca vêm pré-marcados na vassoura. O app só carrega um pacote de modelo cuja assinatura confere com "
            "uma chave em que VOCÊ confia; sem modelo, sem chave ou com assinatura inválida a IA fica indisponível e não opina. "
            "O app traz um modelo de AMOSTRA: a página GuihGuih AI instala e ativa com um clique (e confirmação). Aqui você pode "
            "usar outro pacote de modelo. Nada é enviado para fora."
        )
        ai_note.setObjectName("muted")
        ai_note.setWordWrap(True)
        engine_form.addRow(ai_note)
        self.ai_enabled = QCheckBox("Usar a IA local nas verificações")
        self.ai_enabled.setChecked(self.store.get_preference("ai_enabled", "0") == "1")
        engine_form.addRow(self.ai_enabled)
        self.ai_dir = QLineEdit(self.store.get_preference("ai_model_dir", "") or "")
        self.ai_dir.setPlaceholderText(str(default_dirs(self.store)[0]))
        browse_ai = QPushButton("Escolher pasta…")
        browse_ai.clicked.connect(self.choose_ai_dir)
        ai_row = QHBoxLayout()
        ai_row.addWidget(self.ai_dir, 1)
        ai_row.addWidget(browse_ai)
        engine_form.addRow("Pasta do pacote de modelo", ai_row)
        trust = QPushButton("Confiar numa chave pública de modelo…")
        trust.clicked.connect(self.trust_ai_key)
        engine_form.addRow(trust)
        self.ai_status = QLabel("IA local desativada.")
        self.ai_status.setObjectName("muted")
        self.ai_status.setWordWrap(True)
        engine_form.addRow(self.ai_status)
        test_ai = QPushButton("Testar modelo e salvar")
        test_ai.clicked.connect(self.save_ai_settings)
        engine_form.addRow(test_ai)

        defender_heading = QLabel("Microsoft Defender (Windows)")
        defender_heading.setObjectName("cardTitle")
        engine_form.addRow(defender_heading)
        defender_note = QLabel(
            "Integração só de leitura: o GuihGuih Cyber pergunta ao Defender o estado dele e, se você ativar abaixo, "
            "pede que ELE verifique a mesma pasta e mostra o veredito dele junto com o seu. Nunca desativa o Defender, "
            "nunca cria exclusões e não altera as configurações dele (inclusive a proteção em nuvem, que é dele). "
            "Requisitos: Windows com o Defender ativo como antivírus."
        )
        defender_note.setObjectName("muted")
        defender_note.setWordWrap(True)
        engine_form.addRow(defender_note)
        self.defender_enabled = QCheckBox("Pedir ao Defender para verificar a pasta junto com cada verificação")
        self.defender_enabled.setChecked(self.store.get_preference("defender_scan_enabled", "0") == "1")
        engine_form.addRow(self.defender_enabled)
        self.defender_status = QLabel("Estado do Defender ainda não consultado.")
        self.defender_status.setObjectName("muted")
        self.defender_status.setWordWrap(True)
        engine_form.addRow(self.defender_status)
        check_defender = QPushButton("Consultar Defender e salvar")
        check_defender.clicked.connect(self.save_defender_settings)
        engine_form.addRow(check_defender)

        native_heading = QLabel("Proteção nativa do sistema (somente leitura)")
        native_heading.setObjectName("cardTitle")
        engine_form.addRow(native_heading)
        self.native_status = QLabel(
            "Mostra o que o seu sistema operacional já oferece (Defender e outros antivírus no Windows, Gatekeeper/XProtect "
            "no macOS, AppArmor/SELinux no Linux). Não altera nem desativa nada e não envia dados."
        )
        self.native_status.setObjectName("muted")
        self.native_status.setWordWrap(True)
        engine_form.addRow(self.native_status)
        check_native = QPushButton("Consultar proteção nativa")
        check_native.clicked.connect(self.show_native_protection)
        engine_form.addRow(check_native)

        sweep_heading = QLabel("Vassoura")
        sweep_heading.setObjectName("cardTitle")
        engine_form.addRow(sweep_heading)
        self.sweep_enabled = QCheckBox(
            "Permitir que a vassoura MOVA achados para a quarentena (sempre com sua confirmação)"
        )
        self.sweep_enabled.setChecked(self.store.get_preference("sweep_enabled", "0") == "1")
        self.sweep_enabled.toggled.connect(lambda on: self.store.set_preference("sweep_enabled", "1" if on else "0"))
        engine_form.addRow(self.sweep_enabled)
        layout.addWidget(engine_card)

        limitations = self._card(
            "ESTADO REAL",
            "Recursos ainda em desenvolvimento",
            "A GuihGuih AI é um modelo de amostra, não validado (veja a página GuihGuih AI). Rede e proteção contra ransomware ainda não estão implementadas. "
            "Esta tela não ativa proteção em tempo real.",
        )
        layout.addWidget(limitations)
        layout.addStretch()
        self.stack.addWidget(page)

    def save_settings(self):
        interval = float(self.monitor_interval.currentData())
        self.store.set_preference("monitor_poll_interval", str(interval))
        self.monitor.interval = interval
        retention = int(self.history_retention.currentData())
        self.store.set_preference("history_retention_days", str(retention))
        removed = self.store.apply_retention()
        self.refresh_history()
        retention_text = (
            "histórico sem limite de tempo" if retention == 0 else f"histórico mantido por {retention} dias"
        )
        if removed["scans"] or removed["alerts"]:
            retention_text += f" ({removed['scans']} verificações e {removed['alerts']} alertas antigos removidos; a quarentena não é afetada)"
        self.settings_feedback.setText(
            f"Preferências salvas: polling (se necessário) a cada {self.monitor_interval.currentData():g} s; "
            f"alerta a partir de {self.ransomware_threshold.currentData()} alterações por 10 s; "
            f"{retention_text}."
        )
        self.ransomware_detector.threshold = int(self.ransomware_threshold.currentData())
        self.settings_feedback.setStyleSheet("color:#80ffd1;")
        self.store.set_preference("ransomware_change_threshold", str(self.ransomware_detector.threshold))

    def show_native_protection(self):
        lines = []
        for item in detect_native_protection():
            mark = "✔" if item.present else "✖"
            scan = " · pode ser acionado para verificar pastas" if item.on_demand_scan else ""
            lines.append(f"{mark} {item.name}: {item.detail}{scan}")
        self.native_status.setText("\n".join(lines))

    def _build_ai_page(self, layout):
        layout.setSpacing(14)
        about = QLabel(
            "Modelo de aprendizado de máquina que roda neste computador (ONNX), treinado offline com o conjunto público "
            "EMBER2024 (Apache-2.0). Ele lê a estrutura de executáveis Windows (PE) e devolve uma ESTIMATIVA de risco, não um "
            "veredito. Nada é enviado para fora, nada é executado, e achados da IA nunca vêm pré-marcados na vassoura."
        )
        about.setObjectName("muted")
        about.setWordWrap(True)
        layout.addWidget(about)
        self.ai_page_status = QLabel("")
        self.ai_page_status.setWordWrap(True)
        self.ai_page_status.setObjectName("cardTitle")
        layout.addWidget(self.ai_page_status)
        self.ai_page_detail = QLabel("")
        self.ai_page_detail.setObjectName("muted")
        self.ai_page_detail.setWordWrap(True)
        layout.addWidget(self.ai_page_detail)
        buttons = QHBoxLayout()
        self.ai_activate_button = QPushButton("Ativar a IA local (modelo de amostra)…")
        self.ai_activate_button.setObjectName("primary")
        self.ai_activate_button.clicked.connect(self.activate_ai)
        buttons.addWidget(self.ai_activate_button)
        self.ai_deactivate_button = QPushButton("Desativar")
        self.ai_deactivate_button.clicked.connect(self.deactivate_ai)
        buttons.addWidget(self.ai_deactivate_button)
        self.ai_test_button = QPushButton("Testar num arquivo…")
        self.ai_test_button.clicked.connect(self.test_ai_file)
        buttons.addWidget(self.ai_test_button)
        buttons.addStretch()
        layout.addLayout(buttons)
        limits = QLabel(
            "Limites que você precisa saber: o modelo incluído é uma AMOSTRA, não validada. Na amostra de teste ele pegou cerca "
            "de 75% do malware com ~0,03% de alarmes falsos, mas em amostras novas e difíceis só ~7%. Os alarmes falsos em "
            "software real ainda não foram medidos (use models/measure_fp.py). Só PE (.exe, .dll…), sem scripts, documentos, "
            ".NET ou outros sistemas. Não substitui o Microsoft Defender nem outro antivírus."
        )
        limits.setObjectName("muted")
        limits.setWordWrap(True)
        layout.addWidget(limits)

    def _ai_paths(self):
        default_bundle, trusted = default_dirs(self.store)
        chosen = (self.store.get_preference("ai_model_dir", "") or "").strip()
        return Path(chosen) if chosen else default_bundle, trusted

    def refresh_ai_page(self):
        self.refresh_overview()
        enabled = self.store.get_preference("ai_enabled", "0") == "1"
        bundle, trusted = self._ai_paths()
        missing = missing_packages()
        sample = sample_dir()
        self.ai_deactivate_button.setEnabled(enabled)
        self.ai_activate_button.setEnabled(not missing and sample is not None)
        self.ai_test_button.setEnabled(False)
        if missing:
            self.ai_page_status.setText("✖  Indisponível neste computador")
            self.ai_page_detail.setText(f"Faltam pacotes: {', '.join(missing)}. {AI_REQUIREMENTS}")
            return
        status = LocalAiEngine(bundle, trusted).status()
        if status.available:
            self.ai_test_button.setEnabled(True)
            self.ai_page_status.setText("✔  Ativa nas verificações" if enabled else "●  Pronta, mas desligada")
            self.ai_page_detail.setText(status.detail)
            self.ai_activate_button.setText("Reinstalar o modelo de amostra…")
            return
        self.ai_activate_button.setText("Ativar a IA local (modelo de amostra)…")
        if sample:
            self.ai_page_status.setText("●  Ainda não configurada")
            self.ai_page_detail.setText(
                "Clique em Ativar para instalar o modelo de amostra que acompanha o app. Você confirma antes."
            )
        else:
            self.ai_page_status.setText("✖  Sem modelo")
            self.ai_page_detail.setText(f"Este pacote não traz o modelo de amostra. Detalhe: {status.detail}")

    def activate_ai(self):
        source = sample_dir()
        if source is None:
            QMessageBox.information(self, "IA local", "Este pacote não traz o modelo de amostra.")
            return
        try:
            fingerprint = key_fingerprint_of_file(source / SAMPLE_KEY)
        except (ModelError, OSError) as exc:
            QMessageBox.critical(self, "IA local", str(exc))
            return
        answer = QMessageBox.warning(
            self,
            "Ativar a IA local?",
            "Vou instalar o modelo de amostra que acompanha o app e confiar na chave que o assinou. O modelo é uma AMOSTRA, "
            "não validada: pode errar nos dois sentidos e só avalia executáveis Windows (PE). Ele só opina; não move nem apaga "
            "nada. Você pode desativar quando quiser.\n\nImpressão digital da chave (SHA-256):\n" + fingerprint,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        default_bundle, trusted = default_dirs(self.store)
        try:
            install_sample(source, default_bundle, trusted)
        except (ModelError, OSError) as exc:
            QMessageBox.critical(self, "IA local", f"Não foi possível instalar o modelo: {exc}")
            return
        self.store.set_preference("ai_model_dir", "")
        self.store.set_preference("ai_enabled", "1")
        self.ai_dir.setText("")
        self.ai_enabled.setChecked(True)
        self.refresh_ai_page()

    def deactivate_ai(self):
        self.store.set_preference("ai_enabled", "0")
        self.ai_enabled.setChecked(False)
        self.refresh_ai_page()

    def test_ai_file(self):
        path = QFileDialog.getOpenFileName(self, "Arquivo executável (PE) para a IA avaliar")[0]
        if not path:
            return
        bundle, trusted = self._ai_paths()
        engine = LocalAiEngine(bundle, trusted)
        try:
            with open(path, "rb") as handle:
                scored = engine.score(handle, Path(path).stat().st_size)
        except (EngineError, OSError) as exc:
            QMessageBox.warning(self, "Testar a IA", f"A IA não conseguiu avaliar o arquivo: {exc}")
            return
        finally:
            engine.close()
        if scored is None:
            QMessageBox.information(
                self,
                "Testar a IA",
                "Este arquivo não é um executável Windows (PE) dentro do tamanho que o modelo avalia.",
            )
            return
        score, model = scored
        verdict = (
            "ACIMA do limiar: seria sinalizado."
            if score >= model.threshold
            else "abaixo do limiar: não seria sinalizado."
        )
        QMessageBox.information(
            self,
            "Testar a IA",
            f"Nota de risco {score:.4f} (limiar {model.threshold:.4f}): {verdict}\n\nÉ uma estimativa de um modelo de amostra, "
            "não um veredito.",
        )

    def choose_ai_dir(self):
        path = QFileDialog.getExistingDirectory(
            self, "Pasta do pacote de modelo (model.onnx, manifest.json, manifest.sig)"
        )
        if path:
            self.ai_dir.setText(path)

    def trust_ai_key(self):
        path = QFileDialog.getOpenFileName(self, "Chave pública do assinante do modelo (.pub)")[0]
        if not path:
            return
        try:
            fingerprint = key_fingerprint_of_file(path)
        except (ModelError, OSError) as exc:
            QMessageBox.critical(self, "Chave pública", str(exc))
            return
        answer = QMessageBox.warning(
            self,
            "Confiar nesta chave?",
            "Modelos assinados com esta chave poderão ser usados pela IA local para opinar sobre seus arquivos. "
            "Só confie se você conhece quem a gerou e conferiu a impressão digital por outro canal.\n\n"
            f"Impressão digital (SHA-256):\n{fingerprint}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            trust_key(path, default_dirs(self.store)[1])
        except (ModelError, OSError) as exc:
            QMessageBox.critical(self, "Chave pública", str(exc))
            return
        self.ai_status.setText(
            f'Chave {fingerprint[:16]}… adicionada às chaves de confiança. Use "Testar modelo e salvar".'
        )
        self.ai_status.setStyleSheet("")

    def save_ai_settings(self):
        directory = self.ai_dir.text().strip()
        self.store.set_preference("ai_enabled", "1" if self.ai_enabled.isChecked() else "0")
        self.store.set_preference("ai_model_dir", directory)
        default_bundle, trusted = default_dirs(self.store)
        status = LocalAiEngine(directory or default_bundle, trusted).status()
        if status.available:
            prefix = (
                "IA local ativa" if self.ai_enabled.isChecked() else "IA local desativada (modelo válido encontrado)"
            )
            self.ai_status.setText(f"{prefix} · {status.detail}")
            self.ai_status.setStyleSheet("color:#80ffd1;" if self.ai_enabled.isChecked() else "")
        else:
            self.ai_status.setText(f"IA local indisponível: {status.detail}. Requisitos: {AI_REQUIREMENTS}")
            self.ai_status.setStyleSheet("color:#ff9d9d;")
        self.refresh_ai_page()

    def choose_yara_dir(self):
        path = QFileDialog.getExistingDirectory(self, "Pasta com os pacotes de regras YARA")
        if path:
            self.yara_dir.setText(path)

    def save_yara_settings(self):
        directory = self.yara_dir.text().strip()
        licenses = self.yara_licenses.text().strip()
        self.store.set_preference("yara_enabled", "1" if self.yara_enabled.isChecked() else "0")
        self.store.set_preference("yara_rules_dir", directory)
        self.store.set_preference("yara_allowed_licenses", licenses)
        if not directory:
            self.yara_status.setText("Escolha a pasta de regras. Sem ela o YARA-X não é usado.")
            self.yara_status.setStyleSheet("color:#ff9d9d;" if self.yara_enabled.isChecked() else "")
            return
        status = YaraEngine(directory, parse_license_list(licenses)).status()
        if status.available:
            prefix = "YARA-X ativo" if self.yara_enabled.isChecked() else "YARA-X desativado (regras válidas)"
            self.yara_status.setText(f"{prefix} · {status.detail}")
            self.yara_status.setStyleSheet("color:#80ffd1;" if self.yara_enabled.isChecked() else "")
        else:
            self.yara_status.setText(f"YARA-X indisponível: {status.detail}. Requisitos: {status.requirements}")
            self.yara_status.setStyleSheet("color:#ff9d9d;")

    def save_defender_settings(self):
        self.store.set_preference("defender_scan_enabled", "1" if self.defender_enabled.isChecked() else "0")
        status = self.defender.status()
        self.defender_status.setText(
            f"Microsoft Defender: {status.detail}"
            if status.available
            else f"Microsoft Defender indisponível: {status.detail}. Requisitos: {status.requirements}"
        )
        self.defender_status.setStyleSheet("color:#80ffd1;" if status.available else "color:#ff9d9d;")

    def save_engine_settings(self):
        address = self.clamd_address.text().strip()
        engine = ClamdEngine(address=address or None)
        self.store.set_preference("clamav_enabled", "1" if self.clamav_enabled.isChecked() else "0")
        self.store.set_preference("clamd_address", address)
        status = engine.status()
        if not self.clamav_enabled.isChecked():
            text = "ClamAV desativado. " + (f"(clamd responde: {status.detail}.)" if status.available else "")
            color = ""
        elif status.available:
            text = f"ClamAV ativo · {status.detail}. As próximas verificações usam o clamd local."
            color = "color:#80ffd1;"
        else:
            text = f"ClamAV ativado, mas indisponível: {status.detail}. Requisitos: {status.requirements}. Verificações seguem só com as regras locais e avisam isso."
            color = "color:#ff9d9d;"
        self.engine_status.setText(text)
        self.engine_status.setStyleSheet(color)

    def _logo(self, size):
        label = QLabel()
        label.setFixedSize(size, size)
        label.setAccessibleName("Logo oficial do GuihGuih Cyber")
        label.setPixmap(
            QPixmap(str(LOGO_PATH)).scaled(
                size, size, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
        )
        return label

    def _title(self, title, subtitle):
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 0, 0, 12)
        h = QLabel(title)
        h.setObjectName("title")
        s = QLabel(subtitle)
        s.setObjectName("muted")
        layout.addWidget(h)
        layout.addWidget(s)
        return box

    def _card(self, kicker, title, detail):
        box = QFrame()
        box.setObjectName("card")
        layout = QVBoxLayout(box)
        a = QLabel(kicker)
        a.setObjectName("accent")
        b = QLabel(title)
        b.setObjectName("cardTitle")
        c = QLabel(detail)
        c.setObjectName("muted")
        layout.addWidget(a)
        layout.addWidget(b)
        layout.addWidget(c)
        return box

    def _feature_note(self, title):
        notes = {
            "Rede": "Coleta de eventos de serviços autorizados, reputação e bloqueio não implementados.",
            "Ransomware": "Detecção comportamental e backups versionados não implementados.",
        }
        return notes.get(title, "")

    def choose_scan(self, folder):
        path = (
            QFileDialog.getExistingDirectory(self, "Selecionar pasta")
            if folder
            else QFileDialog.getOpenFileName(self, "Selecionar arquivo")[0]
        )
        if path:
            self.start_scan(path)

    def scan_home(self):
        self.start_scan(str(Path.home()))

    def start_system_scan(self):
        plan = system_scan(data_dir=self.store.path.parent)
        answer = QMessageBox.question(
            self,
            f"Varrer {plan.label}",
            f"Vou ler todos os arquivos de {plan.root} (pode levar de dezenas de minutos a horas, conforme o disco). "
            "É só leitura: nada é movido, apagado ou enviado para fora. Não sigo atalhos/junções e não abro arquivos que "
            "estão só na nuvem (para não baixá-los). Arquivos do sistema sem permissão aparecem como erro. Você acompanha e "
            "pode cancelar na página Verificação; os achados só vão para a quarentena se você usar a vassoura e confirmar.\n\nComeçar agora?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.nav.setCurrentRow(1)
        self.start_scan(str(plan.root), exclude=plan.exclude)

    def start_scan(self, path, exclude=()):
        if self._scanning:
            QMessageBox.information(
                self, "Verificação", "Já há uma verificação em andamento. Cancele-a ou espere terminar."
            )
            return
        self._scanning = True
        self.cancel.clear()
        self.summary.setText("Verificando…")
        threading.Thread(target=self._scan_worker, args=(path, tuple(exclude)), daemon=True).start()

    def _show_scan_progress(self, text):
        if self._scanning:
            self.summary.setText(text)

    def _scan_failed(self, message):
        self.summary.setText(f"A verificação falhou: {message}")

    def _scan_worker(self, path, exclude=()):
        try:
            engines = self._engines_override if self._engines_override is not None else build_engines(self.store)
            started = datetime.now(UTC)
            last_update = [0.0]

            def progress(count, item):
                now = time.monotonic()
                if now - last_update[0] >= 0.5:
                    last_update[0] = now
                    self.signals.scan_progress.emit(f"Verificando… {count} arquivos · {item['path']}")

            report = scan_path(path, self.cancel, progress=progress, engines=engines, exclude=exclude)
            if self.store.get_preference("defender_scan_enabled", "0") == "1" and not report["cancelled"]:
                self._add_defender_verdict(report, path, started)
            report["scan_id"] = self.store.save_scan(report)
        except Exception as exc:  # never leave the window stuck on "Verificando…"
            self._scanning = False
            self.signals.scan_failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self._scanning = False
        self.signals.completed.emit(report)

    def _add_defender_verdict(self, report, path, started):
        status = self.defender.status()
        if not status.available:
            report["engine_notes"].append(f"Microsoft Defender ativado, mas indisponível: {status.detail}")
            return
        try:
            self.defender.request_scan(path, self.cancel)
            # Detections are timestamped by Defender; allow a little clock slack.
            merge_detections(report, self.defender.detections(since=started - timedelta(seconds=5)), path)
        except DefenderError as exc:
            report["engine_notes"].append(f"Microsoft Defender: {exc}")
            report["incomplete_count"] += 1

    def show_report(self, report):
        self.last_report = report
        self.results.setRowCount(0)
        for result in report["files"]:
            row = self.results.rowCount()
            self.results.insertRow(row)
            reason = "; ".join(f"{f['rule_id']}: {f['explanation']}" for f in result["findings"])
            for col, value in enumerate(
                [
                    result["status"],
                    result["path"],
                    result["sha256"] or "—",
                    reason or result["error"] or "Nenhuma regra acionada",
                ]
            ):
                self.results.setItem(row, col, QTableWidgetItem(str(value)))
        self.summary.setText(
            f"Varredura #{report['scan_id']} · {report['files_scanned']} arquivos · {report['finding_count']} achados · {report['error_count']} erros"
            + (" · cancelada" if report["cancelled"] else "")
            + (f" · motores: {', '.join(report['engines_used'])}" if report.get("engines_used") else "")
            + (
                f" · {report['incomplete_count']} não verificados por completo"
                if report.get("incomplete_count")
                else ""
            )
            + (
                f" · {report['skipped_cloud_only']} só na nuvem (não abertos)"
                if report.get("skipped_cloud_only")
                else ""
            )
            + "".join(f" · {note}" for note in report.get("engine_notes", []))
            + (
                f" · lista exibe só parte dos arquivos limpos ({report['clean_entries_omitted']} omitidos)"
                if report.get("clean_entries_omitted")
                else ""
            )
        )
        self.refresh_history()

    def _choose_sweep_targets(self, plan: SweepPlan) -> list[SweepTarget] | None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Vassoura · confirmar")
        layout = QVBoxLayout(dialog)
        intro = QLabel(
            "Os arquivos marcados serão MOVIDOS para a quarentena criptografada (cópia verificada, depois remoção do "
            "original). Dá para restaurar na página Quarentena. Achados de assinatura vêm marcados; os de regra "
            "heurística não, porque podem ser falsos positivos."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        listing = QListWidget()
        for target in plan.targets:
            item = QListWidgetItem(f"{target.path}  ·  {', '.join(target.rules)}")
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if target.preselected else Qt.CheckState.Unchecked)
            listing.addItem(item)
        layout.addWidget(listing)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Mover para a quarentena")
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        return [t for i, t in enumerate(plan.targets) if listing.item(i).checkState() == Qt.CheckState.Checked]

    def start_sweep(self):
        if self.store.get_preference("sweep_enabled", "0") != "1":
            QMessageBox.information(
                self,
                "Vassoura desativada",
                "A vassoura move arquivos e por isso vem desligada. Ative em Configurações → Vassoura.",
            )
            return
        if not self.last_report:
            QMessageBox.information(self, "Vassoura", "Faça uma verificação primeiro.")
            return
        plan = plan_sweep(self.store, self.last_report)
        if not plan.targets:
            QMessageBox.information(self, "Vassoura", "Nenhum achado elegível. " + self._plan_skips(plan))
            return
        chosen = self._choose_sweep_targets(plan)
        if not chosen:
            return
        result = run_sweep(self.quarantine, chosen, confirmed=True)
        self.refresh_quarantine()
        lines = [f"{len(result.moved)} arquivo(s) movido(s) para a quarentena."]
        lines += [f"Cópia guardada, original mantido: {p} ({why})" for p, why in result.copied_only]
        lines += [f"Não movido: {p} ({why})" for p, why in result.failed]
        self.sweep_summary = "\n".join(lines)
        QMessageBox.information(self, "Vassoura", self.sweep_summary)

    @staticmethod
    def _plan_skips(plan: SweepPlan) -> str:
        parts = []
        if plan.skipped_allowlisted:
            parts.append(f"{plan.skipped_allowlisted} na lista de confiança")
        if plan.skipped_missing:
            parts.append(f"{plan.skipped_missing} já não existem")
        if plan.skipped_no_hash:
            parts.append(f"{plan.skipped_no_hash} sem hash para conferir (ex.: só o Defender detectou)")
        return ("Ignorados: " + "; ".join(parts) + ".") if parts else ""

    def allow_selected_result(self):
        row = self.results.currentRow()
        if row < 0 or not self.last_report:
            QMessageBox.information(self, "Lista de confiança", "Selecione uma linha com SHA-256 nos resultados.")
            return
        sha = self.results.item(row, 2).text()
        path = self.results.item(row, 1).text()
        if len(sha) != 64:
            QMessageBox.information(self, "Lista de confiança", "Esta linha não tem SHA-256.")
            return
        answer = QMessageBox.warning(
            self,
            "Confiar neste arquivo?",
            f"Arquivos com este SHA-256 nunca serão oferecidos à vassoura.\n\n{path}\n{sha}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.store.allow_hash(sha, path)
            self.refresh_allowlist()

    def refresh_allowlist(self):
        rows = self.store.allowlist()
        self.allow_table.setRowCount(0)
        for item in rows:
            row = self.allow_table.rowCount()
            self.allow_table.insertRow(row)
            for col, key in enumerate(["sha256", "path", "added_at"]):
                self.allow_table.setItem(row, col, QTableWidgetItem(str(item[key])))

    def remove_allowed_selected(self):
        row = self.allow_table.currentRow()
        if row >= 0:
            self.store.remove_allowed(self.allow_table.item(row, 0).text())
            self.refresh_allowlist()

    def refresh_overview(self):
        if not hasattr(self, "tiles"):
            return
        rows = self.store.recent_scans(1)
        status = overview_status(rows[0] if rows else None)
        self.hero.setProperty("level", status.level)
        self.hero.style().unpolish(self.hero)
        self.hero.style().polish(self.hero)
        self.status_ring.set_level(status.level)
        self.hero_title.setText(status.title)
        self.hero_detail.setText(status.detail)
        scans = len(self.store.recent_scans(100))
        monitoring = self.monitor.mode in (MODE_EVENTS, MODE_POLLING)
        items = len(self.quarantine.items())
        values = {
            "home": "Verificar agora",
            "monitor": ("Ativo · " + ("eventos do sistema" if self.monitor.mode == MODE_EVENTS else "polling"))
            if monitoring
            else "Desligado",
            "quarantine": "Nenhum item" if not items else (f"{items} item" if items == 1 else f"{items} itens"),
            "ai": "Ligada nas verificações" if self.store.get_preference("ai_enabled", "0") == "1" else "Desligada",
            "history": "Nenhuma ainda"
            if not scans
            else (f"{scans} verificação" if scans == 1 else f"{scans} verificações"),
            "system": "Ver estado em Configurações",
        }
        for key, value in values.items():
            self.tiles[key].set_value(value)

    def refresh_history(self):
        if not hasattr(self, "history"):
            return
        rows = self.store.recent_scans(100)
        self.history.setRowCount(0)
        for item in rows:
            row = self.history.rowCount()
            self.history.insertRow(row)
            for col, key in enumerate(["id", "started_at", "root_path", "files_scanned", "findings"]):
                self.history.setItem(row, col, QTableWidgetItem(str(item[key])))
        self.refresh_overview()

    def add_monitor_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Adicionar pasta monitorada")
        if path:
            try:
                self.monitor.add_folder(path)
                self.mon_events.addItem(f"Pasta permitida: {path}")
            except (OSError, ValueError) as exc:
                QMessageBox.warning(self, "Pasta inválida", str(exc))

    def start_monitor(self):
        try:
            self.monitor.start()
            self.mon_status.setText(f"Ativo · {self.monitor.describe()}")
            self.refresh_overview()
            self.ransomware_status.setText(
                f"Heurística ativa · observando mudanças em arquivos nas pastas escolhidas ({self.monitor.describe()})."
            )
        except ValueError as exc:
            QMessageBox.information(self, "Monitoramento", str(exc))

    def stop_monitor(self):
        self.monitor.stop()
        self.mon_status.setText("Desligado")
        self.refresh_overview()
        self.ransomware_status.setText("Monitoramento desligado; os alertas heurísticos estão pausados.")

    def monitor_event(self, path):
        self.mon_events.addItem(f"Alteração: {path} · considere executar uma verificação")

    def refresh_quarantine(self):
        if not hasattr(self, "qtable"):
            return
        rows = self.quarantine.items()
        self.qtable.setRowCount(0)
        for item in rows:
            row = self.qtable.rowCount()
            self.qtable.insertRow(row)
            for col, key in enumerate(["id", "original_path", "sha256"]):
                self.qtable.setItem(row, col, QTableWidgetItem(item[key]))
            protection = (
                "Criptografada (AES-256-GCM)"
                if item.get("encryption") == ENCRYPTION_V1
                else "Sem criptografia (cópia antiga)"
            )
            self.qtable.setItem(row, 3, QTableWidgetItem(protection))
        self.refresh_overview()

    def quarantine_file(self):
        path = QFileDialog.getOpenFileName(self, "Escolher arquivo para copiar à quarentena")[0]
        if not path:
            return
        answer = QMessageBox.warning(
            self,
            "Confirmar cópia",
            f"Será criada uma cópia protegida. O arquivo original permanecerá no local.\n\n{path}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.quarantine.quarantine_copy(path, confirmed=True)
            self.refresh_quarantine()
        except Exception as exc:
            QMessageBox.critical(self, "Quarentena", str(exc))

    def restore_selected(self):
        row = self.qtable.currentRow()
        if row < 0:
            return
        item_id = self.qtable.item(row, 0).text()
        target = QFileDialog.getSaveFileName(self, "Restaurar cópia em novo caminho")[0]
        if not target:
            return
        answer = QMessageBox.warning(
            self,
            "Confirmar restauração",
            f"Restaurar a cópia para:\n{target}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.quarantine.restore_copy(item_id, target, confirmed=True)
            QMessageBox.information(self, "Restauração", "Cópia restaurada com hash verificado.")
        except Exception as exc:
            QMessageBox.critical(self, "Restauração", str(exc))

    def purge_selected(self):
        row = self.qtable.currentRow()
        if row < 0:
            return
        item_id = self.qtable.item(row, 0).text()
        answer = QMessageBox.warning(
            self,
            "Confirmar exclusão da cópia",
            "Apenas a cópia guardada na quarentena será excluída, sem possibilidade de desfazer. O arquivo original não é alterado.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.quarantine.purge_copy(item_id, confirmed=True)
            self.refresh_quarantine()
        except Exception as exc:
            QMessageBox.critical(self, "Quarentena", str(exc))

    def closeEvent(self, event):
        self.monitor.stop()
        event.accept()


STYLE = """
QWidget { color:#ebf6ff; font-size:14px; }
QMainWindow, QStackedWidget { background:#081320; }
QFrame#sidebar { background:#091a2c; border-right:1px solid #173a53; }
QLabel#brand { font-size:19px; font-weight:800; }
QLabel#sidebarFooter { color:#a1bed2; font-size:11px; padding:10px; border-top:1px solid #23445a; }
QListWidget { background:#0c1d30; border:1px solid #24475d; border-radius:8px; padding:5px; }
QListWidget#navigation { background:transparent; border:0; padding:0; color:#b5cce0; }
QListWidget#navigation::item { padding:10px 12px; border-radius:9px; margin:1px 0; }
QListWidget::item { padding:9px 11px; border-radius:6px; }
QListWidget::item:hover { background:#102e46; }
QListWidget::item:selected { background:#133950; color:#83f1ff; }
QListWidget::item:focus { border:1px solid #29d6ed; }
QLabel#title { font-size:30px; font-weight:800; }
QLabel#muted { color:#b1c8dc; }
QLabel#accent { color:#43e1f2; font-size:11px; font-weight:700; }
QLabel#badge {
    background:#103b39; color:#80ffd1; border:1px solid #22675a; border-radius:9px;
    padding:5px 9px; font-size:11px; font-weight:700;
}
QFrame#hero {
    background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #11375a,stop:1 #0a2035);
    border:1px solid #2d7190; border-radius:18px;
}
QFrame#hero[level="ok"] { border-color:#2a8a68; background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0f3b3f,stop:1 #0a2035); }
QFrame#hero[level="attention"] { border-color:#a8782f; background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #3a3320,stop:1 #0a2035); }
QFrame#hero[level="warn"] { border-color:#b04a4a; background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #3d2229,stop:1 #0a2035); }
QLabel#fine { color:#8fb0c6; font-size:12px; }
QPushButton#bigPrimary { background:#2be0f2; color:#062033; border:0; border-radius:12px; padding:13px 26px; font-size:16px; font-weight:800; }
QPushButton#bigPrimary:hover, QPushButton#bigPrimary:focus { background:#a0f9ff; }
QPushButton#bigPrimary:pressed { background:#1bbfd0; }
QPushButton#bigSecondary { background:transparent; border:1px solid #4a7d99; border-radius:12px; padding:12px 20px; font-size:14px; }
QPushButton#bigSecondary:hover, QPushButton#bigSecondary:focus { border-color:#43e1f2; background:#10304a; }
QPushButton#tile { background:#0f2236; border:1px solid #23465f; border-radius:14px; text-align:left; padding:0; }
QPushButton#tile:hover, QPushButton#tile:focus { border-color:#43e1f2; background:#12304a; }
QLabel#tileTitle { font-size:15px; font-weight:700; background:transparent; }
QLabel#tileValue { color:#9fc2d8; font-size:13px; background:transparent; }
QLabel#heroTitle { font-size:28px; font-weight:800; }
QFrame#card { background:#102338; border:1px solid #23465f; border-radius:11px; padding:12px; }
QLabel#cardTitle { font-size:18px; font-weight:700; }
QComboBox { background:#0c1d30; color:#ebf6ff; border:1px solid #335b75; border-radius:7px; padding:9px 11px; min-width:270px; }
QComboBox:focus, QComboBox:hover { border-color:#43e1f2; }
QComboBox QAbstractItemView { background:#0c1d30; color:#ebf6ff; selection-background-color:#194961; border:1px solid #335b75; }
QPushButton { background:#15334c; color:#ebf6ff; border:1px solid #335b75; border-radius:8px; padding:10px 13px; }
QPushButton:hover, QPushButton:focus { border-color:#43e1f2; }
QPushButton:pressed { background:#204b62; }
QPushButton#primary { background:#2be0f2; color:#062033; border-color:#2be0f2; font-weight:800; }
QPushButton#primary:hover, QPushButton#primary:focus { background:#a0f9ff; border-color:#a0f9ff; }
QPushButton#shortcut { background:#102338; text-align:left; padding:14px 12px; }
QHeaderView::section { background:#15334c; color:#8defff; padding:8px; border:0; }
QTableWidget { background:#0c1d30; alternate-background-color:#102539; gridline-color:#24475d; border:1px solid #24475d; selection-background-color:#194961; selection-color:#fff; }
QMessageBox { background:#0c1d30; }
"""


def main():
    startup_check = sys.argv[1:] == ["--check-startup"]
    if startup_check:
        environ["QT_QPA_PLATFORM"] = "offscreen"
    app = QApplication([sys.argv[0]] if startup_check else sys.argv)
    app.setApplicationName("GuihGuih Cyber")
    app.setWindowIcon(QIcon(str(LOGO_PATH)))
    if startup_check:
        try:
            # Import only: proves cryptography/keyring are bundled, reads no secret.
            backend = KeyringProvider.backend_name()
            if sys.platform in ("win32", "darwin") and backend.startswith("keyring.backends.fail"):
                raise RuntimeError(f"nenhum cofre de credenciais carregado ({backend})")
        except Exception as exc:  # pragma: no cover - packaging problem
            raise SystemExit(f"Bibliotecas do cofre de chaves ausentes no pacote: {exc}") from exc
        try:
            import yara_x  # noqa: F401  # packaging probe only: nothing is compiled or scanned
        except ModuleNotFoundError as exc:
            raise SystemExit(f"Biblioteca YARA-X ausente no pacote: {exc}") from exc
        except Exception:  # e.g. macOS older than the wheel's minimum: the engine reports itself unavailable
            pass
        if environ.get("GUIHGUIH_REQUIRE_AI") == "1" or not missing_packages():
            # Runs the real local-AI pipeline (signature, worker process, features, ONNX) on a synthetic PE.
            # Where the runtime does not exist (macOS Intel) and is not required, the AI is simply unavailable.
            try:
                from .ai_setup import selftest

                selftest()
            except Exception as exc:
                raise SystemExit(f"IA local não funciona neste pacote: {exc}") from exc
        with TemporaryDirectory(prefix="guihguih-startup-") as directory:
            probe = FolderMonitor(lambda path: None)
            probe.add_folder(directory)
            probe.start()
            probe.stop()
            if probe.events_import_failed:  # packaging problem, not an environment limit
                raise SystemExit(f"Biblioteca de eventos de arquivos ausente no pacote: {probe.fallback_reason}")
            window = MainWindow(HistoryStore(Path(directory) / "history.sqlite3"))
            window.show()
            app.processEvents()
            if QPixmap(str(LOGO_PATH)).isNull():
                raise SystemExit("Não foi possível carregar a logo oficial.")
            window.close()
        return
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
