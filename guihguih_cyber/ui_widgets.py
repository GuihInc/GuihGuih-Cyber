"""Custom widgets of the overview: the status ring and the clickable module tiles."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen, QRadialGradient
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from .icons import draw_glyph, make_pixmap

LEVEL_COLORS = {"none": "#43e1f2", "ok": "#3ddc97", "attention": "#ffb84d", "warn": "#ff6b6b"}
LEVEL_MARKS = {"none": "", "ok": "check", "attention": "alert", "warn": "alert"}


class StatusRing(QWidget):
    """A ring with a shield in the middle; its colour and mark follow the overview level."""

    def __init__(self, size: int = 150):
        super().__init__()
        self.level = "none"
        self.setFixedSize(size, size)
        self.setAccessibleName("Estado da verificação")

    def set_level(self, level: str) -> None:
        self.level = level if level in LEVEL_COLORS else "none"
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = QColor(LEVEL_COLORS[self.level])
        box = QRectF(self.rect()).adjusted(8, 8, -8, -8)
        glow = QRadialGradient(box.center(), box.width() / 2)
        inner = QColor(color)
        inner.setAlpha(46)
        glow.setColorAt(0.0, inner)
        glow.setColorAt(1.0, QColor(0, 0, 0, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(glow)
        painter.drawEllipse(box)
        track = QColor(color)
        track.setAlpha(55)
        painter.setPen(QPen(track, 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawEllipse(box)
        painter.setPen(QPen(color, 7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        # "none" is an open ring (nothing measured yet); the other levels are a full ring.
        span = 270 * 16 if self.level == "none" else 360 * 16
        painter.drawArc(box.toRect(), 90 * 16, -span)
        glyph = box.width() * 0.46
        center = box.center()
        draw_glyph(painter, "shield", QRectF(center - QPointF(glyph / 2, glyph / 2), center + QPointF(glyph / 2, glyph / 2)), color, 1.5, LEVEL_MARKS[self.level])


class Tile(QPushButton):
    """A module tile: icon, title and a live value. The whole tile is the button."""

    def __init__(self, icon_name: str, title: str, value: str = ""):
        super().__init__()
        self.setObjectName("tile")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(78)
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 10, 14, 10)
        row.setSpacing(12)
        icon = QLabel()
        icon.setPixmap(make_pixmap(icon_name, "#43e1f2", 30))
        icon.setFixedSize(30, 30)
        icon.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        row.addWidget(icon)
        texts = QVBoxLayout()
        texts.setSpacing(2)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("tileTitle")
        self.value_label = QLabel(value)
        self.value_label.setObjectName("tileValue")
        self.value_label.setWordWrap(True)
        for label in (self.title_label, self.value_label):
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            texts.addWidget(label)
        row.addLayout(texts, 1)
        self.setAccessibleName(title)

    def set_value(self, value: str) -> None:
        self.value_label.setText(value)
        self.setAccessibleDescription(value)


def spacer(width: int) -> QWidget:
    widget = QWidget()
    widget.setFixedWidth(width)
    return widget
