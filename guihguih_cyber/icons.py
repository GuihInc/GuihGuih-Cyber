"""Original line icons drawn with QPainter (no image files, no third-party icon sets), at any size and colour."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

NAMES = ("shield", "home", "search", "eye", "box", "clock", "chip", "globe", "lock", "gear", "folder", "disk")


def _path(*steps) -> QPainterPath:
    path = QPainterPath()
    for step in steps:
        kind, *args = step
        getattr(path, kind)(*args)
    return path


def draw_glyph(painter: QPainter, name: str, rect: QRectF, color: QColor, width: float = 1.8, mark: str = "") -> None:
    """Draw glyph `name` inside rect (24x24 design grid). `mark` adds "check" or "alert" inside the shield."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.translate(rect.topLeft())
    painter.scale(rect.width() / 24, rect.height() / 24)
    pen = QPen(color, width, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    line = painter.drawLine
    if name == "shield":
        painter.drawPath(_path(("moveTo", 12, 2.8), ("lineTo", 19.5, 5.8), ("lineTo", 19.5, 12), ("cubicTo", 19.5, 16.6, 16.4, 19.8, 12, 21.4),
                               ("cubicTo", 7.6, 19.8, 4.5, 16.6, 4.5, 12), ("lineTo", 4.5, 5.8), ("closeSubpath",)))
        if mark == "check":
            painter.drawPolyline([QPointF(8.3, 12.2), QPointF(11, 14.9), QPointF(15.9, 9.2)])
        elif mark == "alert":
            line(QPointF(12, 8), QPointF(12, 13))
            painter.drawPoint(QPointF(12, 16.2))
    elif name == "home":
        painter.drawPath(_path(("moveTo", 3.5, 11), ("lineTo", 12, 3.8), ("lineTo", 20.5, 11), ("moveTo", 5.8, 9.4), ("lineTo", 5.8, 20), ("lineTo", 18.2, 20), ("lineTo", 18.2, 9.4)))
        painter.drawPolyline([QPointF(10, 20), QPointF(10, 14.5), QPointF(14, 14.5), QPointF(14, 20)])
    elif name == "search":
        painter.drawEllipse(QPointF(10.5, 10.5), 6.2, 6.2)
        line(QPointF(15.2, 15.2), QPointF(20.5, 20.5))
    elif name == "eye":
        painter.drawPath(_path(("moveTo", 2.5, 12), ("cubicTo", 5, 7, 8.4, 5.5, 12, 5.5), ("cubicTo", 15.6, 5.5, 19, 7, 21.5, 12),
                               ("cubicTo", 19, 17, 15.6, 18.5, 12, 18.5), ("cubicTo", 8.4, 18.5, 5, 17, 2.5, 12)))
        painter.drawEllipse(QPointF(12, 12), 3.2, 3.2)
    elif name == "box":
        painter.drawRoundedRect(QRectF(3, 4, 18, 4.6), 1.2, 1.2)
        painter.drawPath(_path(("moveTo", 4.8, 8.6), ("lineTo", 4.8, 19), ("lineTo", 19.2, 19), ("lineTo", 19.2, 8.6)))
        line(QPointF(10, 12.6), QPointF(14, 12.6))
    elif name == "clock":
        painter.drawEllipse(QPointF(12, 12), 8.6, 8.6)
        painter.drawPolyline([QPointF(12, 7), QPointF(12, 12), QPointF(15.6, 14)])
    elif name == "chip":
        painter.drawRoundedRect(QRectF(7, 7, 10, 10), 1.6, 1.6)
        painter.drawRect(QRectF(10, 10, 4, 4))
        for offset in (9.5, 14.5):
            line(QPointF(offset, 3.5), QPointF(offset, 7))
            line(QPointF(offset, 17), QPointF(offset, 20.5))
            line(QPointF(3.5, offset), QPointF(7, offset))
            line(QPointF(17, offset), QPointF(20.5, offset))
    elif name == "globe":
        painter.drawEllipse(QPointF(12, 12), 8.6, 8.6)
        painter.drawEllipse(QPointF(12, 12), 3.6, 8.6)
        line(QPointF(3.4, 12), QPointF(20.6, 12))
    elif name == "lock":
        painter.drawRoundedRect(QRectF(5.5, 10.5, 13, 9.5), 2, 2)
        painter.drawPath(_path(("moveTo", 8.5, 10.5), ("lineTo", 8.5, 8), ("arcTo", QRectF(8.5, 4, 7, 8), 180, -180), ("lineTo", 15.5, 10.5)))
    elif name == "gear":
        painter.drawEllipse(QPointF(12, 12), 3, 3)
        painter.drawEllipse(QPointF(12, 12), 6.6, 6.6)
        for step in range(8):
            painter.save()
            painter.translate(12, 12)
            painter.rotate(step * 45)
            line(QPointF(0, -6.6), QPointF(0, -9.4))
            painter.restore()
    elif name == "folder":
        painter.drawPath(
            _path(("moveTo", 3.5, 7), ("lineTo", 3.5, 18.5), ("lineTo", 20.5, 18.5), ("lineTo", 20.5, 9), ("lineTo", 11, 9), ("lineTo", 9.2, 6.2), ("lineTo", 4.3, 6.2), ("closeSubpath",))
        )
    elif name == "disk":
        painter.drawRoundedRect(QRectF(3, 8, 18, 9), 2.4, 2.4)
        line(QPointF(6.5, 14), QPointF(10.5, 14))
        painter.drawPoint(QPointF(17.2, 14))
    painter.restore()


def make_pixmap(name: str, color: str, size: int, ratio: float = 2.0, mark: str = "") -> QPixmap:
    pixmap = QPixmap(int(size * ratio), int(size * ratio))
    pixmap.setDevicePixelRatio(ratio)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    draw_glyph(painter, name, QRectF(0, 0, size, size), QColor(color), mark=mark)
    painter.end()
    return pixmap


def make_icon(name: str, color: str = "#9fc2d8", selected: str = "#83f1ff", size: int = 20) -> QIcon:
    icon = QIcon()
    icon.addPixmap(make_pixmap(name, color, size), QIcon.Mode.Normal)
    icon.addPixmap(make_pixmap(name, selected, size), QIcon.Mode.Selected)
    return icon
