import gradio as gr
from transformers import ViTForImageClassification, ViTImageProcessor
from PIL import Image
import torch
from duckduckgo_search import DDGS
import wikipedia
from googlesearch import search as google_search

# Load model (ViT classifier)
MODEL_ID = "wambugu71/crop_leaf_diseases_vit"  # ViT: corn/potato/rice/wheat classes
model = ViTForImageClassification.from_pretrained(MODEL_ID)
processor = ViTImageProcessor.from_pretrained(MODEL_ID)

# Function to get Wikipedia summary
def get_wikipedia_info(query: str) -> str:
    """Get Wikipedia summary for disease information."""
    try:
        wikipedia.set_lang("en")
        # Search for the disease
        search_results = wikipedia.search(query, results=1)
        if search_results:
            page = wikipedia.page(search_results[0])
            summary = page.summary[:500]  # First 500 chars
            return summary
    except:
        pass
    return None

# Function to search for remedies using multiple sources
def search_remedies(disease_label: str) -> str:
    """Search the web for disease remedies and treatment information."""
    if "healthy" in disease_label.lower():
        return (
            "=" * 60 + "\n"
            "🎉 HEALTHY PLANT DETECTED\n"
            "=" * 60 + "\n\n"
            "Your crop appears healthy! Continue these good practices:\n\n"
            "✓ Maintain balanced fertilization\n"
            "✓ Proper spacing between plants\n"
            "✓ Regular crop rotation\n"
            "✓ Keep field clean and sanitized\n"
            "✓ Monitor regularly for early signs of disease\n"
        )
    
    try:
        # Try Wikipedia first (most reliable and free)
        wiki_info = get_wikipedia_info(disease_label)
        
        # Try multiple search engines
        search_results = []
        
        # Method 1: Try DuckDuckGo
        try:
            with DDGS() as ddgs:
                ddg_results = list(ddgs.text(f"{disease_label} plant disease treatment", max_results=3))
                if ddg_results:
                    search_results.extend(ddg_results)
        except:
            pass
        
        # Method 2: If no DuckDuckGo results, try Google search
        if not search_results:
            try:
                google_results = list(google_search(f"{disease_label} plant disease treatment control", num_results=3, lang='en'))
                for url in google_results[:3]:
                    search_results.append({'title': 'Treatment Information', 'body': f'Visit: {url}', 'href': url})
            except:
                pass
        
        # Format the output
        remedy_text = "=" * 70 + "\n"
        remedy_text += f"🌾 DISEASE DETECTED: {disease_label.upper()}\n"
        remedy_text += "=" * 70 + "\n\n"
        
        # Add Wikipedia information if available
        if wiki_info:
            remedy_text += "📚 INFORMATION FROM WIKIPEDIA:\n"
            remedy_text += "-" * 70 + "\n"
            remedy_text += f"{wiki_info}...\n\n"
        
        # Add web search results if available
        if search_results:
            remedy_text += "🌐 ADDITIONAL INFORMATION FROM WEB:\n"
            remedy_text += "-" * 70 + "\n\n"
            
            for i, result in enumerate(search_results[:3], 1):
                if isinstance(result, dict):
                    title = result.get('title', result.get('Title', 'Treatment Information'))
                    snippet = result.get('body', result.get('Body', result.get('snippet', '')))
                    url = result.get('href', '')
                    
                    if snippet:
                        snippet = ' '.join(snippet.split())
                        if len(snippet) > 250:
                            snippet = snippet[:250] + "..."
                        remedy_text += f"📌 {title}\n   {snippet}\n"
                        if url:
                            remedy_text += f"   🔗 {url}\n"
                        remedy_text += "\n"
        
        # Always add recommended practices
        remedy_text += "-" * 70 + "\n"
        remedy_text += "🌱 RECOMMENDED PRACTICES:\n"
        remedy_text += "-" * 70 + "\n"
        remedy_text += "1. Remove and destroy infected plant parts immediately\n"
        remedy_text += "2. Maintain proper field sanitation and hygiene\n"
        remedy_text += "3. Ensure good drainage and avoid waterlogging\n"
        remedy_text += "4. Use disease-resistant varieties if available\n"
        remedy_text += "5. Follow proper crop rotation practices\n"
        remedy_text += "6. Monitor field regularly for early detection\n\n"
        
        remedy_text += "-" * 70 + "\n"
        remedy_text += "💊 TREATMENT OPTIONS:\n"
        remedy_text += "-" * 70 + "\n"
        remedy_text += "• Organic: Neem-based products, biofungicides, compost tea\n"
        remedy_text += "• Chemical: Use approved fungicides/pesticides as per label\n"
        remedy_text += "• Cultural: Proper spacing, balanced nutrition, water management\n\n"
        
        remedy_text += "-" * 70 + "\n"
        remedy_text += "💡 IMPORTANT SAFETY REMINDERS:\n"
        remedy_text += "-" * 70 + "\n"
        remedy_text += "✓ Always read and follow product label instructions\n"
        remedy_text += "✓ Use protective equipment (gloves, mask, goggles)\n"
        remedy_text += "✓ Test on small area first before full application\n"
        remedy_text += "✓ Follow recommended waiting periods before harvest\n"
        remedy_text += "✓ Consult local agricultural experts for best results\n"
        remedy_text += "✓ Store chemicals safely away from children and animals\n\n"
        
        remedy_text += "=" * 70 + "\n"
        remedy_text += f"📞 For specific treatment of '{disease_label}', contact your local agricultural extension office\n"
        remedy_text += "=" * 70
        
        return remedy_text
        
    except Exception as e:
        # Fallback: provide general information even if search fails
        return (
            "=" * 70 + "\n"
            f"🌾 DISEASE DETECTED: {disease_label.upper()}\n"
            "=" * 70 + "\n\n"
            "📋 GENERAL TREATMENT INFORMATION\n"
            "-" * 70 + "\n\n"
            "🌱 RECOMMENDED PRACTICES:\n"
            "-" * 70 + "\n"
            "1. Remove and destroy infected plant parts immediately\n"
            "2. Maintain proper field sanitation and hygiene\n"
            "3. Ensure good drainage and avoid waterlogging\n"
            "4. Use disease-resistant varieties if available\n"
            "5. Follow proper crop rotation practices\n"
            "6. Monitor field regularly for early detection\n\n"
            "💊 TREATMENT OPTIONS:\n"
            "-" * 70 + "\n"
            "• Organic: Neem-based products, biofungicides, compost tea\n"
            "• Chemical: Use approved fungicides/pesticides as per label\n"
            "• Cultural: Proper spacing, balanced nutrition, water management\n\n"
            "💡 IMPORTANT SAFETY REMINDERS:\n"
            "-" * 70 + "\n"
            "✓ Always read and follow product label instructions\n"
            "✓ Use protective equipment (gloves, mask, goggles)\n"
            "✓ Test on small area first before full application\n"
            "✓ Follow recommended waiting periods before harvest\n"
            "✓ Consult local agricultural experts for best results\n"
            "✓ Store chemicals safely away from children and animals\n\n"
            "=" * 70 + "\n"
            f"📞 For specific treatment of '{disease_label}', contact your local agricultural extension office\n"
            "=" * 70
        )


def predict(image):
    inputs = processor(images=image, return_tensors="pt")
    with torch.no_grad():
        outputs = model(**inputs)
        pred = outputs.logits.argmax(-1).item()
    raw_label = model.config.id2label[pred]
    
    # Search for remedies using web search
    remedy_text = search_remedies(raw_label)
    
    return {raw_label: 1.0}, remedy_text  # Label component expects dict or top-1

demo = gr.Interface(
    fn=predict,
    inputs=gr.Image(type="pil", label="Upload crop leaf image"),
    outputs=[gr.Label(num_top_classes=1, label="Predicted label"), gr.Textbox(label="Treatment & Remedy Information", lines=20)],
    title="🌾 Crop Disease Detection & Remedy Assistant (ViT)",
    description="Upload a crop leaf image (rice, corn, potato, wheat). The app detects diseases and provides treatment information from web sources."
)

if __name__ == "__main__":
    demo.launch()
