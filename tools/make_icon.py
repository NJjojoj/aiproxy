# -*- coding: utf-8 -*-
"""为 aiproxy 生成精致个性图标：渐变圆角盾牌 + 发光闪电 + 外层光晕。
4 倍超采样渲染再缩小，保证 16px 小尺寸也清晰。输出多尺寸 .ico 与 web favicon。"""
import os
from PIL import Image, ImageDraw, ImageFont, ImageFilter

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT_ICO = os.path.join(ROOT, 'aiproxy.ico')
OUT_FAV = os.path.join(ROOT, 'web', 'favicon.ico')

SS = 4          # 超采样倍数
BASE = 512      # 输出基准尺寸
W = H = BASE * SS


def shield_mask(s):
    """圆角盾牌蒙版：上宽下尖，边角圆滑。"""
    m = s * 0.055
    img = Image.new('L', (s, s), 0)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([m, m, s - m, s * 0.78], radius=s * 0.15, fill=255)
    d.polygon([(m, s * 0.78), (s - m, s * 0.78), (s * 0.5, s - m)], fill=255)
    # 底尖与上圆角之间做平滑过渡（再叠一层窄圆角矩形抹掉尖角锯齿）
    d.polygon([(s * 0.5, s - m), (s - m, s * 0.78), (s * 0.62, s * 0.78)], fill=255)
    d.polygon([(s * 0.5, s - m), (m, s * 0.78), (s * 0.38, s * 0.78)], fill=255)
    return img


def shield_gradient(s):
    """盾牌主体：深靛蓝 -> 紫罗兰 -> 青的竖向渐变。"""
    grad = Image.new('RGBA', (s, s), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grad)
    c_top = (59, 71, 221)    # indigo-600
    c_mid = (124, 58, 237)   # violet-600
    c_bot = (6, 182, 212)    # cyan-500
    for y in range(s):
        t = y / s
        if t < 0.5:
            k = t / 0.5
            r = int(c_top[0] + (c_mid[0] - c_top[0]) * k)
            gg = int(c_top[1] + (c_mid[1] - c_top[1]) * k)
            b = int(c_top[2] + (c_mid[2] - c_top[2]) * k)
        else:
            k = (t - 0.5) / 0.5
            r = int(c_mid[0] + (c_bot[0] - c_mid[0]) * k)
            gg = int(c_mid[1] + (c_bot[1] - c_mid[1]) * k)
            b = int(c_mid[2] + (c_bot[2] - c_mid[2]) * k)
        gd.line([(0, y), (s, y)], fill=(r, gg, b, 255))
    # 顶部高光：左上角一块柔光，增加体积感
    hl = Image.new('RGBA', (s, s), (0, 0, 0, 0))
    hd = ImageDraw.Draw(hl)
    hd.ellipse([s * 0.12, s * 0.04, s * 0.78, s * 0.46], fill=(255, 255, 255, 46))
    hl = hl.filter(ImageFilter.GaussianBlur(s * 0.06))
    grad = Image.alpha_composite(grad, hl)
    return grad


def draw_lightning(img):
    """居中白色发光闪电，带内层高光与外发光。"""
    s = img.size[0]
    pts = [
        (s * 0.60, s * 0.14),
        (s * 0.42, s * 0.46),
        (s * 0.53, s * 0.46),
        (s * 0.44, s * 0.86),
        (s * 0.61, s * 0.52),
        (s * 0.52, s * 0.52),
        (s * 0.63, s * 0.14),
    ]
    # 外发光层（黄色柔光）
    glow = Image.new('RGBA', (s, s), (0, 0, 0, 0))
    ImageDraw.Draw(glow).polygon(pts, fill=(253, 224, 71, 200))
    glow = glow.filter(ImageFilter.GaussianBlur(s * 0.022))
    img = Image.alpha_composite(img, glow)
    d = ImageDraw.Draw(img)
    d.polygon(pts, fill=(255, 255, 255, 255))
    # 内层高光（靠左的窄条，制造立体切面）
    pts2 = [
        (s * 0.60, s * 0.14),
        (s * 0.47, s * 0.46),
        (s * 0.53, s * 0.46),
        (s * 0.49, s * 0.86),
        (s * 0.61, s * 0.52),
        (s * 0.55, s * 0.52),
        (s * 0.63, s * 0.14),
    ]
    d.polygon(pts2, fill=(255, 255, 255, 110))
    return img


def render(size):
    s = size * SS
    # 1) 外层光晕：盾牌下方一圈柔光，悬浮感
    halo = Image.new('RGBA', (s, s), (0, 0, 0, 0))
    hd = ImageDraw.Draw(halo)
    m = s * 0.055
    hd.rounded_rectangle([m - s * 0.04, m - s * 0.04, s - m + s * 0.04, s * 0.78 + s * 0.04],
                         radius=s * 0.15, fill=(124, 58, 237, 150))
    halo = halo.filter(ImageFilter.GaussianBlur(s * 0.05))
    # 2) 盾牌主体 + 渐变
    body = Image.new('RGBA', (s, s), (0, 0, 0, 0))
    grad = shield_gradient(s)
    mask = shield_mask(s)
    body.paste(grad, (0, 0), mask)
    # 3) 叠光晕（光晕只在盾牌轮廓外露出，营造悬浮）
    out = Image.alpha_composite(halo, body)
    # 4) 闪电
    out = draw_lightning(out)
    # 5) 盾牌描边：细亮边，把主体从光晕里勾出来
    edge = Image.new('L', (s, s), 0)
    ed = ImageDraw.Draw(edge)
    ed.rounded_rectangle([m, m, s - m, s * 0.78], radius=s * 0.15, outline=255, width=int(s * 0.012))
    ed.line([(m, s * 0.78), (s * 0.5, s - m)], fill=255, width=int(s * 0.012))
    ed.line([(s - m, s * 0.78), (s * 0.5, s - m)], fill=255, width=int(s * 0.012))
    edge = edge.filter(ImageFilter.GaussianBlur(s * 0.004))
    stroke = Image.new('RGBA', (s, s), (255, 255, 255, 235))
    out = Image.composite(stroke, out, edge)
    return out.resize((size, size), Image.LANCZOS)


def main():
    base = render(BASE)
    sizes = [16, 24, 32, 48, 64, 128, 256, 512]
    imgs = [render(sz) for sz in sizes]
    base.save(OUT_ICO, format='ICO', sizes=[(s, s) for s in sizes])
    print('已生成', OUT_ICO, sizes)
    os.makedirs(os.path.dirname(OUT_FAV), exist_ok=True)
    fav = Image.new('RGBA', (64, 64), (0, 0, 0, 0))
    fav.paste(render(64), (0, 0), render(64))
    fav.save(OUT_FAV, format='ICO', sizes=[(16, 16), (32, 32), (64, 64)])
    print('已生成', OUT_FAV)


if __name__ == '__main__':
    main()
