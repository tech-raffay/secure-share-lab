"""Desktop views and their sender, receiver, and lab workflows."""

from datetime import datetime
import os
from pathlib import Path
import sqlite3
import tempfile

from cryptography import x509
from PySide6.QtCore import Qt, Signal, QPointF
from PySide6.QtGui import QColor, QPainter, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QButtonGroup, QComboBox, QFileDialog, QFrame,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QPushButton, QScrollArea,
    QSpinBox, QStackedWidget, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)

from . import lab
from .security import (
    ALICE, BILAL, CHECKS, CIPHERS, MAX_PACKAGE, ShareError, demo_failure,
    digest, fingerprint, read_bounded, receive, seal, verify_certificate,
)
from .store import validate_chain


SAMPLE = Path(__file__).resolve().parent.parent / 'samples' / 'transfer-brief.txt'
ERRORS = (ShareError, OSError, sqlite3.Error)


def apply_theme(app):
    app.setStyle('Fusion')
    app.setStyleSheet(Path(__file__).with_name('theme.qss').read_text(encoding='utf-8'))


def label(text='', role='', wrap=False):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setProperty('role', role)
    widget.setWordWrap(wrap)
    return widget


def button(text, action, variant=''):
    widget = QPushButton(text)
    widget.setProperty('variant', variant)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    widget.clicked.connect(action)
    return widget


def restyle(widget, name, value):
    widget.setProperty(name, value)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def notice(widget, text, tone='info'):
    restyle(widget, 'notice', tone)
    widget.setMargin(9)
    widget.setText(text)
    widget.setVisible(bool(text))


def card(title, description=''):
    widget = QFrame(objectName='card')
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(21, 17, 21, 19)
    layout.setSpacing(11)
    layout.addWidget(label(title, 'section'))
    if description:
        layout.addWidget(label(description, 'muted', True))
    return widget, layout


def form_field(layout, title, widget):
    caption = label(title, 'field')
    caption.setBuddy(widget)
    layout.addWidget(caption)
    layout.addWidget(widget)
    return caption


def output_line(accessible_name):
    widget = QLineEdit(readOnly=True)
    widget.setProperty('role', 'mono')
    widget.setAccessibleName(accessible_name)
    return widget


def password_field():
    widget = QLineEdit(placeholderText='Enter profile passphrase', maxLength=128)
    widget.setEchoMode(QLineEdit.EchoMode.Password)
    return widget


def atomic_write(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temporary = Path(temp.name)
        try:
            temp.write(data)
            temp.close()
            os.replace(temporary, path)
        finally:
            temp.close()
            temporary.unlink(missing_ok=True)


def brand_mark():
    pixmap = QPixmap(42, 42)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor('#3469d4'))
    painter.drawRoundedRect(0, 0, 42, 42, 11, 11)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    pen = QPen(QColor('#ffffff'), 1.8)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    painter.setPen(pen)
    painter.drawPolygon(QPolygonF([QPointF(x, y) for x, y in
                                   [(21, 9), (31, 13), (30, 23), (26, 29), (21, 33),
                                    (16, 29), (12, 23), (11, 13)]]))
    painter.drawPolyline(QPolygonF([QPointF(16, 21), QPointF(20, 25), QPointF(26, 17)]))
    painter.end()
    return pixmap


class FilePicker(QFrame):
    changed = Signal(object)

    def __init__(self, package=False):
        super().__init__(objectName='drop')
        self.package = package
        self.path = None
        self.setAcceptDrops(True)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(13, 12, 13, 12)
        description = QVBoxLayout()
        description.setSpacing(3)
        self.name = label('Drop an encrypted package' if package else 'Drop a file here', 'field', True)
        self.detail = label('.sfs transfer package' if package else 'Up to 25 MiB · any file type', 'muted')
        description.addWidget(self.name)
        description.addWidget(self.detail)
        layout.addLayout(description, 1)
        layout.addWidget(button('Browse', self.browse))

    def browse(self):
        filters = 'Secure Share package (*.sfs);;All files (*)' if self.package else 'All files (*)'
        path, _ = QFileDialog.getOpenFileName(self, 'Choose a package' if self.package else 'Choose a file',
                                              '', filters)
        if path:
            self.set_path(path)

    def set_path(self, path):
        self.path = Path(path)
        self.name.setText(self.path.name)
        try:
            size = self.path.stat().st_size
            self.detail.setText(f'{size:,} bytes selected')
        except OSError:
            self.detail.setText('File could not be accessed')
        self.changed.emit(self.path)

    def dragEnterEvent(self, event):
        urls = event.mimeData().urls()
        if len(urls) == 1 and urls[0].isLocalFile() and Path(urls[0].toLocalFile()).is_file():
            event.acceptProposedAction()

    def dropEvent(self, event):
        self.set_path(event.mimeData().urls()[0].toLocalFile())
        event.acceptProposedAction()


class Selector(QComboBox):
    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(QColor('#4c6180'), 1.5)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        x, y = self.width() - 15, self.height() / 2
        painter.drawPolyline(QPolygonF([QPointF(x - 4, y - 2), QPointF(x, y + 2), QPointF(x + 4, y - 2)]))
        painter.end()


class Results(QFrame):
    def __init__(self, show_empty_hashes=True):
        super().__init__(objectName='card')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 15, 18, 16)
        layout.setSpacing(7)
        layout.addWidget(label('Verification results', 'section'))
        self.rows = []
        for name in CHECKS:
            row = QFrame(objectName='check')
            row_layout = QVBoxLayout(row)
            row_layout.setContentsMargins(9, 5, 9, 6)
            row_layout.setSpacing(1)
            heading = QHBoxLayout()
            heading.addWidget(label(name, 'field'))
            heading.addStretch()
            status = label()
            heading.addWidget(status)
            row_layout.addLayout(heading)
            detail = label('', 'muted', True)
            row_layout.addWidget(detail)
            layout.addWidget(row)
            self.rows.append((row, status, detail))
        self.hash_fields = []
        self.show_empty_hashes = show_empty_hashes
        for title in ('Original SHA-256', 'Recalculated SHA-256'):
            field = output_line(title)
            field.setPlaceholderText('Available after verification')
            caption = form_field(layout, title, field)
            self.hash_fields.append((caption, field))
        self.set_result()

    def set_result(self, result=None):
        for index, (row, status, detail) in enumerate(self.rows):
            value = result.checks[index] if result else None
            state = value.status if value else 'Pending'
            restyle(row, 'status', state)
            restyle(status, 'status', state)
            status.setText(state)
            detail.setText(value.detail if value else '')
            detail.setVisible(bool(value))
        hashes = (result.original_hash, result.recalculated_hash) if result else ('', '')
        for (caption, field), value in zip(self.hash_fields, hashes):
            field.setText(value)
            field.setCursorPosition(0)
            show_hash = bool(value) or self.show_empty_hashes
            caption.setVisible(show_hash)
            field.setVisible(show_hash)


class Window(QMainWindow):
    def __init__(self, store):
        super().__init__()
        self.store = store
        self.identities = {}
        self.nav = {}
        self.received = None
        self.audit_demo = False
        self.audit_blocks = []
        self.setWindowTitle('Secure Share Lab — File Sharing & Digital Authentication')
        self.setMinimumSize(890, 560)
        self.resize(1240, 850)
        outer = QWidget()
        self.setCentralWidget(outer)
        frame = QHBoxLayout(outer)
        frame.setContentsMargins(0, 0, 0, 0)
        frame.setSpacing(0)
        sidebar = QWidget(objectName='sidebar')
        sidebar.setFixedWidth(228)
        frame.addWidget(sidebar)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(15, 24, 15, 20)
        sidebar_layout.setSpacing(7)
        branding = QHBoxLayout()
        branding.setSpacing(9)
        mark = label()
        mark.setPixmap(brand_mark())
        branding.addWidget(mark)
        brand = QVBoxLayout()
        brand.setSpacing(0)
        brand.addWidget(label('Secure Share Lab', 'brand'))
        brand.addWidget(label('Information Security', 'sidebarSubtitle'))
        branding.addLayout(brand, 1)
        sidebar_layout.addLayout(branding)
        sidebar_layout.addSpacing(25)

        workspace = QWidget(objectName='workspace')
        frame.addWidget(workspace, 1)
        main = QVBoxLayout(workspace)
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)
        header = QWidget(objectName='topbar')
        header.setFixedHeight(53)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(28, 0, 28, 0)
        self.breadcrumb = label('', 'breadcrumb')
        header_layout.addWidget(self.breadcrumb)
        header_layout.addStretch()
        header_layout.addWidget(label('Offline workspace', 'tag'), alignment=Qt.AlignmentFlag.AlignVCenter)
        main.addWidget(header)
        self.stack = QStackedWidget()
        main.addWidget(self.stack, 1)
        group = QButtonGroup(self)

        for section, pages in (
            ('TRANSFERS', [('Send', self._make_send), ('Receive', self._make_receive),
                           ('Identities', self._make_identities), ('Audit', self._make_audit)]),
            ('LEARNING', [('Cryptography Lab', self._make_lab)]),
        ):
            sidebar_layout.addWidget(label(section, 'sidebarSection'))
            for name, build in pages:
                page = build()
                scroll = QScrollArea(widgetResizable=True)
                scroll.setWidget(page)
                index = self.stack.addWidget(scroll)
                nav = button(name, lambda _=False, title=name, idx=index: self.show_page(title, idx), 'nav')
                nav.setCheckable(True)
                group.addButton(nav)
                sidebar_layout.addWidget(nav)
                self.nav[name] = nav
            sidebar_layout.addSpacing(15)
        sidebar_layout.addStretch()
        sidebar_layout.addWidget(QFrame(objectName='sideDivider'))
        sidebar_layout.addWidget(label('BSCS · Semester 7', 'sidebarSubtitle'))
        self.sender_list.currentIndexChanged.connect(self._reset_send)
        self.recipient_list.currentIndexChanged.connect(self._reset_send)
        self.receive_profile.currentIndexChanged.connect(self._reset_receive)
        self.refresh_profiles()
        self.show_page('Send', 0)

    def show_page(self, name, index):
        self.stack.setCurrentIndex(index)
        self.nav[name].setChecked(True)
        self.breadcrumb.setText(f'Workspace  /  {name}')
        if name == 'Audit':
            self.refresh_audit(False)

    def _page(self, title, description):
        page = QWidget(objectName='page')
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 21, 28, 22)
        layout.setSpacing(15)
        heading = QVBoxLayout()
        heading.setSpacing(4)
        heading.addWidget(label(title, 'hero'))
        heading.addWidget(label(description, 'subtitle', True))
        layout.addLayout(heading)
        return page, layout

    def _make_send(self):
        page, layout = self._page('Send an encrypted file',
                                 'Create a signed transfer package that only the selected recipient can open.')
        columns = QHBoxLayout()
        columns.setSpacing(16)
        form, fields = card('Transfer details')
        profiles = QHBoxLayout()
        self.sender_list, self.recipient_list = Selector(), Selector()
        for title, widget in (('Sender', self.sender_list), ('Recipient', self.recipient_list)):
            pair = QVBoxLayout()
            pair.setSpacing(5)
            form_field(pair, title, widget)
            profiles.addLayout(pair, 1)
        fields.addLayout(profiles)
        self.sender_pw = password_field()
        form_field(fields, 'Sender passphrase', self.sender_pw)
        self.send_file = FilePicker()
        self.send_file.changed.connect(lambda _: self._reset_send())
        form_field(fields, 'File to send', self.send_file)
        fields.addWidget(button('Use sample file', lambda: self.send_file.set_path(SAMPLE)),
                         alignment=Qt.AlignmentFlag.AlignLeft)
        self.cipher = Selector()
        self.cipher.addItems(CIPHERS)
        self.cipher.currentTextChanged.connect(self._reset_send)
        form_field(fields, 'File encryption', self.cipher)
        self.send_notice = label(wrap=True)
        self.send_notice.hide()
        fields.addWidget(self.send_notice)
        fields.addWidget(button('Encrypt and export package', self.choose_export, 'primary'))
        columns.addWidget(form, 6)

        aside, explanation = card('Package details', 'Review what protects this transfer.')
        for title, body in (
            ('File protection', 'Authenticated encryption protects the file and detects ciphertext changes.'),
            ('Recipient key', 'RSA-OAEP wraps the file key using the recipient’s certified public key.'),
            ('Sender signature', 'RSA-PSS binds the file digest to the sender and this transfer.'),
        ):
            explanation.addWidget(label(title, 'field'))
            explanation.addWidget(label(body, 'muted', True))
        self.send_export = label('No package exported yet.', 'muted', True)
        explanation.addWidget(self.send_export)
        self.sent_hash = output_line('Original file SHA-256')
        self.sent_hash.setPlaceholderText('Available after export')
        form_field(explanation, 'Original file SHA-256', self.sent_hash)
        self.copy_send_hash = button('Copy full SHA-256', self.copy_hash)
        self.copy_send_hash.setEnabled(False)
        explanation.addWidget(self.copy_send_hash, alignment=Qt.AlignmentFlag.AlignLeft)
        explanation.addStretch()
        columns.addWidget(aside, 4)
        layout.addLayout(columns)
        layout.addStretch()
        return page

    def _reset_send(self):
        self.sent_hash.clear()
        self.sent_hash.setToolTip('')
        self.copy_send_hash.setEnabled(False)
        self.send_export.setText('No package exported yet.')
        notice(self.send_notice, '')

    def copy_hash(self):
        QApplication.clipboard().setText(self.sent_hash.toolTip())

    def choose_export(self):
        if not self.send_file.path:
            notice(self.send_notice, 'Choose a file first.', 'bad')
            return
        suggested = f'{self.send_file.path.stem}.sfs'
        path, _ = QFileDialog.getSaveFileName(self, 'Export encrypted package', suggested,
                                              'Secure Share package (*.sfs)')
        if path:
            self.export_package(Path(path))

    def export_package(self, destination):
        try:
            if not self.send_file.path:
                raise ShareError('Choose a file first.')
            if destination.suffix.lower() != '.sfs':
                destination = Path(str(destination) + '.sfs')
                if destination.exists():
                    raise ShareError('Enter the full .sfs filename to confirm replacement.')
            if destination.resolve() == self.send_file.path.resolve():
                raise ShareError('Choose a destination different from the source file.')
            sender = self.identities[self.sender_list.currentData()]
            recipient = self.identities[self.recipient_list.currentData()]
            data = read_bounded(self.send_file.path)
            package = seal(data, self.send_file.path.name, sender, recipient, self.store.root,
                           self.sender_pw.text(), self.cipher.currentText())
            atomic_write(destination, package)
        except ERRORS as error:
            notice(self.send_notice, str(error), 'bad')
            return False
        file_hash = digest(data)
        self.sent_hash.setText(f'{file_hash[:16]}…{file_hash[-12:]}')
        self.sent_hash.setToolTip(file_hash)
        self.copy_send_hash.setEnabled(True)
        self.sent_hash.setCursorPosition(0)
        self.send_export.setText(f'{destination.name} · {len(package):,} bytes · {self.cipher.currentText()}')
        notice(self.send_notice, f'Package exported for {recipient.name}.', 'good')
        return True

    def _make_receive(self):
        page, layout = self._page('Receive and verify a file',
                                 'Unlock the package, verify the sender, and compare the file digests before saving.')
        columns = QHBoxLayout()
        columns.setSpacing(16)
        form, fields = card('Open transfer')
        self.receive_profile = Selector()
        form_field(fields, 'Recipient profile', self.receive_profile)
        self.receiver_pw = password_field()
        form_field(fields, 'Recipient passphrase', self.receiver_pw)
        self.receive_file = FilePicker(package=True)
        self.receive_file.changed.connect(lambda _: self._reset_receive())
        form_field(fields, 'Encrypted package', self.receive_file)
        fields.addWidget(button('Verify and decrypt', self.verify_transfer, 'primary'))
        self.save_button = button('Save verified file', self.choose_save)
        self.save_button.setEnabled(False)
        fields.addWidget(self.save_button)
        self.receive_notice = label(wrap=True)
        self.receive_notice.hide()
        fields.addWidget(self.receive_notice)
        fields.addStretch()
        columns.addWidget(form, 4)
        self.results = Results()
        columns.addWidget(self.results, 6)
        layout.addLayout(columns)
        layout.addStretch()
        return page

    def _reset_receive(self):
        self.received = None
        self.save_button.setEnabled(False)
        self.results.set_result()
        notice(self.receive_notice, '')

    def verify_transfer(self):
        self._reset_receive()
        if not self.receive_file.path:
            notice(self.receive_notice, 'Choose an encrypted package first.', 'bad')
            return None
        try:
            recipient = self.identities[self.receive_profile.currentData()]
            package = read_bounded(self.receive_file.path, MAX_PACKAGE)
            result = receive(package, recipient, self.store.root, self.receiver_pw.text())
            self.results.set_result(result)
            if not result.verified:
                notice(self.receive_notice, 'Transfer blocked. Review the failed check.', 'bad')
                return result
            block = self.store.record(result, recipient)
        except ERRORS as error:
            notice(self.receive_notice, str(error), 'bad')
            return None
        self.received = result
        self.save_button.setEnabled(True)
        audit = f'Added to audit as block {block}.' if block else 'Already recorded in the audit chain.'
        notice(self.receive_notice, f'{result.filename} verified. {audit}', 'good')
        return result

    def choose_save(self):
        if not self.received:
            return
        path, _ = QFileDialog.getSaveFileName(self, 'Save verified file', self.received.filename)
        if path:
            self.save_verified(Path(path))

    def save_verified(self, destination):
        if not self.received:
            return False
        try:
            if destination.resolve() == self.receive_file.path.resolve():
                raise ShareError('Choose a destination different from the encrypted package.')
            atomic_write(destination, self.received.data)
        except ERRORS as error:
            notice(self.receive_notice, str(error), 'bad')
            return False
        notice(self.receive_notice, f'Verified file saved as {destination.name}.', 'good')
        return True

    def _make_identities(self):
        page, layout = self._page('Identities and certificates',
                                 'Manage registered profiles and inspect the public keys trusted by this workspace.')
        columns = QHBoxLayout()
        columns.setSpacing(16)
        inspector, inspect_layout = card('Certificate inspector')
        self.identity_list = Selector()
        form_field(inspect_layout, 'Profile', self.identity_list)
        self.purpose = Selector()
        self.purpose.addItems(['Digital signing', 'Recipient key encryption'])
        form_field(inspect_layout, 'Key purpose', self.purpose)
        self.cert_status = label(wrap=True)
        inspect_layout.addWidget(self.cert_status)
        self.cert_lines = {}
        for title in ('Subject', 'Issuer', 'Validity (UTC)', 'Public-key fingerprint (SHA-256)'):
            widget = output_line(title)
            self.cert_lines[title] = widget
            form_field(inspect_layout, title, widget)
        inspect_layout.addStretch()
        self.identity_list.currentIndexChanged.connect(self.show_certificate)
        self.purpose.currentIndexChanged.connect(self.show_certificate)
        columns.addWidget(inspector, 6)

        registration, registration_layout = card('Register a profile',
                                                  'Generate a signing key and a separate recipient encryption key.')
        self.new_name = QLineEdit(placeholderText='Full name', maxLength=60)
        self.new_password = password_field()
        self.confirm_password = password_field()
        form_field(registration_layout, 'Display name', self.new_name)
        form_field(registration_layout, 'Passphrase', self.new_password)
        form_field(registration_layout, 'Confirm passphrase', self.confirm_password)
        registration_layout.addWidget(button('Create certified profile', self.register, 'primary'))
        self.register_notice = label(wrap=True)
        self.register_notice.hide()
        registration_layout.addWidget(self.register_notice)
        registration_layout.addStretch()
        columns.addWidget(registration, 4)
        layout.addLayout(columns)
        layout.addStretch()
        return page

    def register(self):
        try:
            if self.new_password.text() != self.confirm_password.text():
                raise ShareError('The passphrases differ.')
            profile = self.store.register(self.new_name.text(), self.new_password.text())
        except ERRORS as error:
            notice(self.register_notice, str(error), 'bad')
            return
        for field in (self.new_name, self.new_password, self.confirm_password):
            field.clear()
        self.refresh_profiles()
        self.identity_list.setCurrentIndex(self.identity_list.findData(profile.id))
        notice(self.register_notice, f'Created certificates for {profile.name}.', 'good')

    def show_certificate(self):
        identity = self.identities.get(self.identity_list.currentData())
        if not identity:
            return
        signing = self.purpose.currentIndex() == 0
        cert = x509.load_pem_x509_certificate(identity.signing_cert if signing else identity.wrapping_cert)
        period = f'{cert.not_valid_before_utc:%d %b %Y %H:%M} to {cert.not_valid_after_utc:%d %b %Y %H:%M}'
        values = (cert.subject.rfc4514_string(), cert.issuer.rfc4514_string(), period, fingerprint(cert))
        for field, value in zip(self.cert_lines.values(), values):
            field.setText(value)
            field.setCursorPosition(0)
        try:
            verify_certificate(cert, self.store.root, identity.id, 'sign' if signing else 'wrap')
            notice(self.cert_status, 'Trusted certificate · identity, validity, and key usage verified.', 'good')
        except ShareError as error:
            notice(self.cert_status, str(error), 'bad')

    def refresh_profiles(self):
        self.identities = {profile.id: profile for profile in self.store.identities()}
        for selector, name in ((self.sender_list, ALICE), (self.recipient_list, BILAL),
                               (self.receive_profile, BILAL), (self.identity_list, ALICE)):
            previous = selector.currentData()
            selector.blockSignals(True)
            selector.clear()
            for profile in self.identities.values():
                selector.addItem(profile.name, profile.id)
            index = selector.findData(previous) if previous else selector.findText(name)
            selector.setCurrentIndex(max(index, 0))
            selector.blockSignals(False)
        self.show_certificate()

    def _make_audit(self):
        page, layout = self._page('Transfer audit', 'Inspect verified transfers and validate the links between audit blocks.')
        widget, contents = card('Audit chain')
        actions = QHBoxLayout()
        actions.addWidget(button('Validate chain', self.check_audit, 'primary'))
        actions.addWidget(button('Simulate tampering', lambda: self.refresh_audit(True)))
        actions.addWidget(button('View saved chain', lambda: self.refresh_audit(False)))
        actions.addStretch()
        contents.addLayout(actions)
        self.audit_notice = label(wrap=True)
        contents.addWidget(self.audit_notice)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(['Block', 'File', 'Sender', 'Recipient', 'Local time'])
        self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setMinimumHeight(160)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self.show_block)
        contents.addWidget(self.table)
        self.block_lines = {}
        for title in ('File SHA-256', 'Previous block hash', 'Block hash'):
            field = output_line(title)
            self.block_lines[title] = field
            form_field(contents, title, field)
        layout.addWidget(widget)
        layout.addStretch()
        return page

    def refresh_audit(self, demo):
        try:
            blocks = self.store.blocks()
        except ERRORS as error:
            notice(self.audit_notice, str(error), 'bad')
            return
        if demo and (not blocks or not validate_chain(blocks).valid):
            notice(self.audit_notice, 'Record a verified transfer on a valid chain before running this demo.', 'info')
            return
        self.audit_demo = demo
        if demo:
            blocks[0] = {**blocks[0], 'file': 'changed-in-demo.txt'}
        self.audit_blocks = blocks
        self.table.setRowCount(len(blocks))
        for row, block in enumerate(blocks):
            block = block if isinstance(block, dict) else {}
            try:
                timestamp = datetime.fromisoformat(block['timestamp']).astimezone().strftime('%d %b %Y  %H:%M')
            except (KeyError, ValueError, TypeError):
                timestamp = 'Unavailable'
            values = (block.get('index', row + 1), block.get('file', 'Invalid record'),
                      block.get('sender', ''), block.get('receiver', ''), timestamp)
            for col, value in enumerate(values):
                self.table.setItem(row, col, QTableWidgetItem(str(value)))
        if blocks:
            self.table.selectRow(0)
        self.show_block()
        self.check_audit()

    def show_block(self):
        row = self.table.currentRow()
        block = self.audit_blocks[row] if 0 <= row < len(self.audit_blocks) else {}
        block = block if isinstance(block, dict) else {}
        for field, key in zip(self.block_lines.values(), ('file_hash', 'previous', 'hash')):
            field.setText(str(block.get(key, '')))
            field.setCursorPosition(0)

    def check_audit(self):
        result = validate_chain(self.audit_blocks)
        prefix = 'Demo copy' if self.audit_demo else 'Saved chain'
        state = 'Valid' if result.valid else 'Invalid'
        notice(self.audit_notice, f'{prefix} · {state}. {result.detail}', 'good' if result.valid else 'bad')
        return result

    def _make_lab(self):
        page, layout = self._page('Cryptography Lab', 'Explore the algorithms and reproduce the security checks for the viva.')
        self.tabs = QTabWidget()
        self.tabs.addTab(self._caesar_tab(), 'Caesar cipher')
        self.tabs.addTab(self._ecc_tab(), 'ECDH key agreement')
        self.tabs.addTab(self._math_tab(), 'Cryptographic math')
        self.tabs.addTab(self._failures_tab(), 'Security tests')
        layout.addWidget(self.tabs)
        layout.addStretch()
        return page

    def _tab(self, title, introduction):
        page = QWidget()
        page.setAutoFillBackground(False)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(10)
        layout.addWidget(label(title, 'section'))
        layout.addWidget(label(introduction, 'muted', True))
        return page, layout

    def _caesar_tab(self):
        page, layout = self._tab('Caesar cipher', 'Shift each letter by the chosen amount. This exercise uses classroom text.')
        self.classical_input = QLineEdit('Meet at the library.')
        form_field(layout, 'Original text', self.classical_input)
        self.shift = QSpinBox(minimum=0, maximum=25, value=3)
        form_field(layout, 'Letter shift', self.shift)
        self.classical_cipher = output_line('Encrypted text')
        self.classical_plain = output_line('Decrypted text')
        form_field(layout, 'Encrypted text', self.classical_cipher)
        form_field(layout, 'Decrypted text', self.classical_plain)
        self.classical_input.textChanged.connect(self.update_caesar)
        self.shift.valueChanged.connect(self.update_caesar)
        self.update_caesar()
        return page

    def update_caesar(self):
        cipher = lab.caesar(self.classical_input.text(), self.shift.value())
        self.classical_cipher.setText(cipher)
        self.classical_plain.setText(lab.caesar(cipher, -self.shift.value()))

    def _ecc_tab(self):
        page, layout = self._tab('Derive the same key on both sides',
                                 'Each party generates a P-256 key pair, exchanges its public key, and derives a '
                                 '256-bit symmetric key with HKDF-SHA-256.')
        self.ecc_left = output_line('Sender derived-key fingerprint')
        self.ecc_right = output_line('Receiver derived-key fingerprint')
        form_field(layout, 'Alice’s derived-key fingerprint', self.ecc_left)
        form_field(layout, 'Bilal’s derived-key fingerprint', self.ecc_right)
        layout.addWidget(button('Run key agreement', self.run_ecc, 'primary'),
                         alignment=Qt.AlignmentFlag.AlignLeft)
        self.ecc_notice = label(wrap=True)
        self.ecc_notice.hide()
        layout.addWidget(self.ecc_notice)
        layout.addWidget(label('P-256 uses a 256-bit field and is used here for key agreement. The transfer '
                               'workflow uses a 2048-bit RSA modulus for key wrapping and signatures.', 'muted', True))
        layout.addStretch()
        return page

    def run_ecc(self):
        left, right = lab.agreement()
        self.ecc_left.setText(left)
        self.ecc_right.setText(right)
        for field in (self.ecc_left, self.ecc_right):
            field.setCursorPosition(0)
        notice(self.ecc_notice, 'Match · both parties derived the same symmetric key.' if left == right
               else 'The derived-key fingerprints differ.', 'good' if left == right else 'bad')

    def _math_tab(self):
        page, layout = self._tab('Work through the arithmetic',
                                 'Change the inputs to see the operations behind the classroom algorithms.')
        self.math_operation = Selector()
        self.math_operation.addItems(['GCD', 'Modular exponentiation', 'Modular inverse', 'Finite-field multiplication'])
        form_field(layout, 'Operation', self.math_operation)
        inputs = QHBoxLayout()
        self.math_inputs = []
        for title, start, minimum in (('A', 17, 0), ('B / exponent', 11, 0), ('Modulus', 29, 2)):
            pair = QVBoxLayout()
            widget = QSpinBox(minimum=minimum, maximum=10000, value=start)
            self.math_inputs.append(widget)
            form_field(pair, title, widget)
            inputs.addLayout(pair)
        layout.addLayout(inputs)
        layout.addWidget(button('Calculate', self.run_math, 'primary'), alignment=Qt.AlignmentFlag.AlignLeft)
        self.math_answer = label('', 'section', True)
        layout.addWidget(self.math_answer)
        self.math_steps = label('', 'muted', True)
        layout.addWidget(self.math_steps)
        layout.addStretch()
        self.math_operation.currentIndexChanged.connect(self.run_math)
        self.run_math()
        return page

    def run_math(self):
        operation = self.math_operation.currentText()
        self.math_inputs[1].setEnabled(operation != 'Modular inverse')
        self.math_inputs[2].setEnabled(operation != 'GCD')
        try:
            answer, explanation = lab.math_result(operation, *(widget.value() for widget in self.math_inputs))
            self.math_answer.setText(f'Result  {answer}')
            self.math_steps.setText(explanation)
        except ShareError as error:
            self.math_answer.setText('Check the inputs')
            self.math_steps.setText(str(error))

    def _failures_tab(self):
        page, layout = self._tab('Exercise a verification failure',
                                 'Run a case against a temporary classroom transfer and inspect the failed check.')
        row = QHBoxLayout()
        self.failure_case = Selector()
        self.failure_case.addItems(['Wrong key', 'Altered ciphertext', 'Invalid signature',
                                    'Untrusted certificate', 'Hash mismatch', 'Certificate identity mismatch'])
        row.addWidget(self.failure_case, 1)
        row.addWidget(button('Run security test', self.run_failure, 'primary'))
        layout.addLayout(row)
        self.failure_notice = label(wrap=True)
        self.failure_notice.hide()
        layout.addWidget(self.failure_notice)
        self.lab_results = Results(show_empty_hashes=False)
        layout.addWidget(self.lab_results)
        return page

    def run_failure(self):
        profiles = {profile.name: profile for profile in self.identities.values() if profile.demo}
        self.lab_results.set_result()
        try:
            result = demo_failure(self.failure_case.currentText(), read_bounded(SAMPLE),
                                  profiles[ALICE], profiles[BILAL], self.store.root)
        except ERRORS as error:
            notice(self.failure_notice, str(error), 'bad')
            return None
        self.lab_results.set_result(result)
        notice(self.failure_notice, 'Expected result · transfer blocked.' if not result.verified
               else 'Unexpected result · the transfer passed.', 'info' if not result.verified else 'bad')
        return result
