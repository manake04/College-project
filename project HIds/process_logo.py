from PIL import Image

def process():
    try:
        img = Image.open('logo3.png').convert('RGBA')
        data = img.getdata()
        
        # Remove white background
        new_data = []
        for x in data:
            if x[0] > 230 and x[1] > 230 and x[2] > 230:
                new_data.append((255, 255, 255, 0))
            else:
                new_data.append(x)
                
        img.putdata(new_data)
        bbox = img.getbbox()
        if bbox:
            img = img.crop(bbox)
        
        # Save Dark Theme Logo (Original Blue)
        # Assuming original is around the blue you want
        img.thumbnail((250, 250), Image.Resampling.LANCZOS)
        img.save('logo_dark.png')
        
        # Save Light Theme Logo (Orange)
        orange_data = []
        for r, g, b, a in img.getdata():
            if a > 0:
                # Calculate grayscale intensity to preserve some shading
                intensity = int(0.299*r + 0.587*g + 0.114*b)
                # Apply base orange #FF8C42 (255, 140, 66) scaled by intensity
                nr = min(255, int(255 * (intensity/255.0) + 100))
                ng = min(255, int(140 * (intensity/255.0) + 50))
                nb = min(255, int(66 * (intensity/255.0)))
                # Actually, simpler tint calculation for dark blue source -> light orange destination
                # The original icon is blue, so it might be dark. Let's just flat color tint.
                orange_data.append((255, 140, 66, a))
            else:
                orange_data.append((r,g,b,a))
                
        img.putdata(orange_data)
        img.save('logo_light.png')
        print("Success")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    process()
